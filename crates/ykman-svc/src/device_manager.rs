//! Device inventory management.
//!
//! Tracks connected YubiKeys via the event-based [`monitor_yubikeys`] monitor
//! and provides exclusive device locking across clients.
//!
//! The monitor is started when the first client connects and is stopped 30
//! seconds after the last client disconnects. While running, it pushes device
//! Added/Changed/Removed events that keep an in-memory inventory up to date;
//! `update_devices()` caches the projection of that inventory into the RPC device map.
//! Devices released after application use are refreshed before subsequent get
//! requests, since configuration writes need not generate monitor events.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::Duration;

use serde_json::Value;

use yubikit::core::Transport;
use yubikit::device::YubiKeyDevice;
use yubikit::management::UsbInterface;
use yubikit::platform::device::LocalYubiKeyDevice;
use yubikit::platform::monitor::{MonitorHandle, YubiKeyEvent, YubiKeyId, monitor_yubikeys};

use ykman::rpc::error::RpcError;
use ykman::rpc::node::RpcNode;

use crate::device::{DeviceNode, device_data};

const MAX_CLIENTS: usize = 16;

/// How long to keep monitoring after the last client disconnects.
const MONITOR_LINGER: Duration = Duration::from_secs(30);

/// How long to wait for the monitor's initial device enumeration to complete
/// before letting a connecting client proceed.
const MONITOR_READY_TIMEOUT: Duration = Duration::from_secs(3);

/// Manages device inventory and exclusive access.
pub struct DeviceManager {
    state: Mutex<ManagerState>,
    /// Number of connected clients.
    client_count: AtomicUsize,
    /// The running device monitor and its stop-scheduling generation.
    monitor: Mutex<MonitorLifecycle>,
    /// Live device inventory, keyed by stable monitor id. Updated by the
    /// monitor's event callback.
    monitored: Arc<Mutex<HashMap<YubiKeyId, (LocalYubiKeyDevice, u64)>>>,
    /// Also invalidates the projected inventory on removal or monitor shutdown.
    next_revision: Arc<AtomicU64>,
}

#[derive(Default)]
struct MonitorLifecycle {
    /// The running monitor, if any.
    handle: Option<MonitorHandle>,
    /// Bumped whenever the monitor is (re)started or a pending stop is
    /// cancelled, so stale stop timers become no-ops.
    generation: u64,
}

struct ManagerState {
    projected_revision: Option<u64>,
    /// Current device inventory: name → device info for list_children.
    devices: BTreeMap<String, Value>,
    /// Cached device objects for fast re-open without re-enumeration.
    device_objects: BTreeMap<String, LocalYubiKeyDevice>,
    device_revisions: BTreeMap<String, u64>,
    stale_devices: HashMap<String, u64>,
    /// Devices that are currently opened by a client session.
    locked_devices: HashMap<String, u64>,
}

pub(crate) struct DeviceReservation {
    manager: Arc<DeviceManager>,
    reserved: Vec<(String, u64)>,
}

impl Drop for DeviceReservation {
    fn drop(&mut self) {
        for (name, revision) in &self.reserved {
            self.manager.release_device(name, *revision);
        }
    }
}

impl DeviceManager {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(ManagerState {
                projected_revision: None,
                devices: BTreeMap::new(),
                device_objects: BTreeMap::new(),
                device_revisions: BTreeMap::new(),
                stale_devices: HashMap::new(),
                locked_devices: HashMap::new(),
            }),
            client_count: AtomicUsize::new(0),
            monitor: Mutex::new(MonitorLifecycle::default()),
            monitored: Arc::new(Mutex::new(HashMap::new())),
            next_revision: Arc::new(AtomicU64::new(0)),
        })
    }

    /// Start the device monitor if it is not already running.
    fn start_monitor(self: &Arc<Self>) {
        let mut lifecycle = recover_lock(self.monitor.lock(), "monitor lifecycle");
        if lifecycle.handle.is_some() {
            return; // Already running (possibly lingering after a disconnect).
        }

        let monitored = Arc::clone(&self.monitored);
        let next_revision = Arc::clone(&self.next_revision);
        let interfaces = UsbInterface::CCID | UsbInterface::FIDO | UsbInterface::OTP;
        let handle = monitor_yubikeys(interfaces, move |event| {
            let mut inv = recover_lock(monitored.lock(), "monitored inventory");
            match event {
                YubiKeyEvent::Added(yk) | YubiKeyEvent::Changed(yk) => {
                    let id = yk.id();
                    let revision = next_revision.fetch_add(1, Ordering::Relaxed) + 1;
                    inv.insert(id, (yk.into_device(), revision));
                }
                YubiKeyEvent::Removed(yk) => {
                    inv.remove(&yk.id());
                    next_revision.fetch_add(1, Ordering::Relaxed);
                }
            }
        });
        lifecycle.handle = Some(handle);
        log::info!("Device monitor started");

        // Block until the initial device enumeration completes so the inventory
        // is populated before the connecting client queries it. Bounded so a
        // stalled scan can't hang the client indefinitely. This runs only on an
        // actual monitor start (first connect, or after the linger window), so
        // holding the lifecycle lock briefly here is acceptable.
        if let Some(handle) = lifecycle.handle.as_ref()
            && !handle.wait_ready(MONITOR_READY_TIMEOUT)
        {
            log::warn!(
                "Device monitor initial scan did not complete within {MONITOR_READY_TIMEOUT:?}"
            );
        }
    }

    /// Notify that a client has connected.
    pub fn client_connected(self: &Arc<Self>) -> bool {
        let mut current = self.client_count.load(Ordering::Relaxed);
        loop {
            if current >= MAX_CLIENTS {
                log::warn!("Rejecting client; maximum client count ({MAX_CLIENTS}) reached");
                return false;
            }
            match self.client_count.compare_exchange_weak(
                current,
                current + 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(prev) => {
                    current = prev;
                    break;
                }
                Err(actual) => current = actual,
            }
        }
        log::debug!("Client connected (count: {})", current + 1);

        // Cancel any pending stop and ensure the monitor is running.
        {
            let mut lifecycle = recover_lock(self.monitor.lock(), "monitor lifecycle");
            lifecycle.generation += 1;
        }
        self.start_monitor();
        true
    }

    /// Notify that a client has disconnected.
    ///
    /// When the last client leaves, schedules the monitor to stop after
    /// [`MONITOR_LINGER`] unless a client reconnects in the meantime.
    pub fn client_disconnected(self: &Arc<Self>) {
        let mut current = self.client_count.load(Ordering::Relaxed);
        let remaining = loop {
            if current == 0 {
                log::warn!("Client disconnect observed with count already at zero");
                return;
            }
            match self.client_count.compare_exchange_weak(
                current,
                current - 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break current - 1,
                Err(actual) => current = actual,
            }
        };
        log::debug!("Client disconnected (count: {remaining})");

        if remaining > 0 {
            return;
        }

        // Last client gone: schedule a delayed stop.
        let generation = {
            let mut lifecycle = recover_lock(self.monitor.lock(), "monitor lifecycle");
            lifecycle.generation += 1;
            lifecycle.generation
        };
        let this = Arc::clone(self);
        thread::spawn(move || {
            thread::sleep(MONITOR_LINGER);
            let handle = {
                let mut lifecycle = recover_lock(this.monitor.lock(), "monitor lifecycle");
                if this.client_count.load(Ordering::Relaxed) == 0
                    && lifecycle.generation == generation
                {
                    lifecycle.handle.take()
                } else {
                    None
                }
            };
            if let Some(handle) = handle {
                handle.stop();
                let mut inventory = recover_lock(this.monitored.lock(), "monitored inventory");
                inventory.clear();
                this.next_revision.fetch_add(1, Ordering::Relaxed);
                let mut state = recover_lock(this.state.lock(), "device manager state");
                state.projected_revision = None;
                state.devices.clear();
                state.device_objects.clear();
                state.device_revisions.clear();
                state.stale_devices.clear();
                log::info!("Device monitor stopped after linger");
            }
        });
    }

    /// Project the live monitored inventory into the RPC device map.
    /// Returns the current device map.
    pub fn update_devices(&self) -> BTreeMap<String, Value> {
        self.projected_state().devices.clone()
    }

    fn projected_state(&self) -> MutexGuard<'_, ManagerState> {
        // Keep revisions stable through projection so concurrent listings cannot
        // reinstate an older snapshot or discard a newer reservation.
        let inventory = recover_lock(self.monitored.lock(), "monitored inventory");
        let revision = self.next_revision.load(Ordering::Relaxed);
        let mut state = self.lock_state();
        if state.projected_revision == Some(revision) {
            return state;
        }
        let mut devices: Vec<(YubiKeyId, LocalYubiKeyDevice, u64)> = inventory
            .iter()
            .map(|(id, (dev, revision))| (*id, dev.clone(), *revision))
            .collect();
        devices.sort_by_key(|(id, _, _)| *id);

        let mut new_devices = BTreeMap::new();
        let mut new_device_objects: BTreeMap<String, LocalYubiKeyDevice> = BTreeMap::new();
        let mut new_revisions = BTreeMap::new();
        let mut serial_counts: HashMap<String, usize> = HashMap::new();

        for (id, dev, revision) in &devices {
            let name = device_name(*id, dev, &mut serial_counts);
            new_devices.insert(name.clone(), device_data(dev));
            new_device_objects.insert(name.clone(), dev.clone());
            new_revisions.insert(name, *revision);
        }

        // Remove locks for devices that are no longer present
        state
            .locked_devices
            .retain(|name, revision| new_revisions.get(name) == Some(revision));
        state
            .stale_devices
            .retain(|name, revision| new_revisions.get(name) == Some(revision));

        state.devices = new_devices;
        state.device_objects = new_device_objects;
        state.device_revisions = new_revisions;
        state.projected_revision = Some(revision);
        state
    }

    /// Return the current monitor revision, refreshing the projected inventory.
    pub fn device_revision(&self, name: &str) -> Option<u64> {
        self.projected_state().device_revisions.get(name).copied()
    }

    pub(crate) fn invalidate_metadata(&self, name: &str, revision: u64) {
        let mut state = self.lock_state();
        if state.locked_devices.get(name) == Some(&revision) {
            state.stale_devices.insert(name.to_string(), revision);
        }
    }

    /// Refresh released devices under exclusive reservations before listing them.
    pub(crate) fn refresh_metadata(self: &Arc<Self>) -> Result<(), RpcError> {
        drop(self.projected_state());
        let devices = {
            let mut state = self.lock_state();
            let devices = state
                .stale_devices
                .iter()
                .filter(|(name, _)| !state.locked_devices.contains_key(*name))
                .map(|(name, revision)| {
                    state
                        .device_objects
                        .get(name)
                        .cloned()
                        .map(|device| (name.clone(), *revision, device))
                        .ok_or_else(|| RpcError::no_such_node(name))
                })
                .collect::<Result<Vec<_>, _>>()?;
            for (name, revision, _) in &devices {
                state.locked_devices.insert(name.clone(), *revision);
            }
            devices
        };
        let _reservation = DeviceReservation {
            manager: Arc::clone(self),
            reserved: devices
                .iter()
                .map(|(name, revision, _)| (name.clone(), *revision))
                .collect(),
        };
        for (name, revision, mut device) in devices {
            device.refresh_info().map_err(|error| {
                RpcError::new(
                    "device-error",
                    format!("Failed to refresh device '{name}': {error}"),
                )
            })?;
            let mut inventory = recover_lock(self.monitored.lock(), "monitored inventory");
            if let Some(entry) = inventory.values_mut().find(|(_, rev)| *rev == revision) {
                let next_revision = self.next_revision.fetch_add(1, Ordering::Relaxed) + 1;
                *entry = (device, next_revision);
            }
            drop(inventory);
            let mut state = self.lock_state();
            if state.stale_devices.get(&name) == Some(&revision) {
                state.stale_devices.remove(&name);
            }
        }
        drop(self.projected_state());
        Ok(())
    }

    /// Construct a device node without acquiring its exclusive lock.
    pub fn open_device(self: &Arc<Self>, name: &str) -> Result<(Box<dyn RpcNode>, u64), RpcError> {
        let state = self.lock_state();
        let device = state
            .device_objects
            .get(name)
            .ok_or_else(|| RpcError::no_such_node(name))?
            .clone();
        let revision = *state.device_revisions.get(name).ok_or_else(|| {
            RpcError::new("device-error", format!("Device '{name}' has no revision"))
        })?;
        Ok((
            Box::new(DeviceNode::new(
                device,
                Arc::clone(self),
                name.to_string(),
                revision,
            )),
            revision,
        ))
    }

    /// Claim a device on its first connection request in a client session.
    pub fn lock_device(&self, name: &str, revision: u64) -> Result<(), RpcError> {
        let mut state = self.lock_state();
        if state.device_revisions.get(name) != Some(&revision) {
            return Err(RpcError::no_such_node(name));
        }
        if state.locked_devices.contains_key(name) {
            return Err(RpcError::new(
                "device-busy",
                format!("Device '{name}' is in use by another client"),
            ));
        }
        state.locked_devices.insert(name.to_string(), revision);
        Ok(())
    }

    /// Reserve monitored FIDO devices while touch selection opens their connections.
    pub(crate) fn reserve_fido_devices(self: &Arc<Self>) -> Result<DeviceReservation, RpcError> {
        let mut state = self.projected_state();
        let reserved: Vec<(String, u64)> = state
            .device_objects
            .iter()
            .filter(|(_, dev)| {
                dev.transport() == Transport::Usb
                    && dev.usb_interfaces().contains(UsbInterface::FIDO)
            })
            .map(|(name, _)| {
                state
                    .device_revisions
                    .get(name)
                    .map(|revision| (name.clone(), *revision))
                    .ok_or_else(|| RpcError::new("device-error", "Device has no revision"))
            })
            .collect::<Result<_, _>>()?;
        if let Some((name, _)) = reserved
            .iter()
            .find(|(name, _)| state.locked_devices.contains_key(name))
        {
            return Err(RpcError::new(
                "device-busy",
                format!("Device '{name}' is in use by another client"),
            ));
        }
        for (name, revision) in &reserved {
            state.locked_devices.insert(name.clone(), *revision);
        }
        Ok(DeviceReservation {
            manager: Arc::clone(self),
            reserved,
        })
    }

    /// Release a device lock when a client disconnects or closes the device.
    pub fn release_device(&self, name: &str, revision: u64) {
        let mut state = self.lock_state();
        if state.locked_devices.get(name) == Some(&revision) {
            state.locked_devices.remove(name);
            log::debug!("Released device lock: {name}");
        }
    }

    /// Get the set of currently locked device names.
    #[allow(dead_code)]
    pub fn locked_devices(&self) -> HashSet<String> {
        self.lock_state().locked_devices.keys().cloned().collect()
    }

    fn lock_state(&self) -> MutexGuard<'_, ManagerState> {
        recover_lock(self.state.lock(), "device manager state")
    }
}

fn recover_lock<'a, T>(
    result: std::sync::LockResult<MutexGuard<'a, T>>,
    name: &str,
) -> MutexGuard<'a, T> {
    match result {
        Ok(guard) => guard,
        Err(poisoned) => {
            log::error!("Recovering poisoned {name}");
            poisoned.into_inner()
        }
    }
}

/// Generate a unique name for a device.
///
/// Uses the serial number when available. Devices without a serial are named
/// after their product with the monitor's device id as suffix, so the name
/// stays stable (and any lock on it valid) when other devices come and go.
fn device_name(
    id: YubiKeyId,
    dev: &LocalYubiKeyDevice,
    counts: &mut HashMap<String, usize>,
) -> String {
    let info = dev.info();
    let Some(serial) = info.serial else {
        // Sanitize the product name (which includes the PID) for use as a node name.
        return format!("{}-{id}", dev.name().replace(' ', "-").to_lowercase());
    };

    let base = serial.to_string();
    let count = counts.entry(base.clone()).or_insert(0);
    *count += 1;
    if *count > 1 {
        format!("{base}-{}", *count - 1)
    } else {
        base
    }
}

#[cfg(test)]
mod tests {
    use super::{DeviceManager, DeviceReservation};
    use std::sync::Arc;
    use std::sync::atomic::Ordering;
    use yubikit::core::Version;
    use yubikit::management::DeviceInfo;

    fn test_device(pid: u16, serial: Option<u32>) -> super::LocalYubiKeyDevice {
        let mut info = DeviceInfo::parse(&[0], Version(5, 4, 3)).unwrap();
        info.serial = serial;
        super::LocalYubiKeyDevice::from_parts(
            None,
            None,
            None,
            Some(pid),
            super::Transport::Usb,
            info,
        )
    }

    #[test]
    fn devices_without_serial_are_listed_alongside_same_version_devices() {
        // A Security Key (no serial) plugged in next to a YubiKey 5 running
        // the same firmware version must not be mistaken for a duplicate.
        let manager = DeviceManager::new();
        {
            let mut inv = manager.monitored.lock().unwrap();
            inv.insert(1, (test_device(0x0407, Some(17671839)), 1));
            inv.insert(2, (test_device(0x0120, None), 2));
        }
        manager.next_revision.store(2, Ordering::Relaxed);

        let devices = manager.update_devices();
        assert_eq!(devices.len(), 2, "{devices:?}");
        assert!(devices.contains_key("17671839"));
        assert!(devices.keys().any(|k| k.parse::<u32>().is_err()));
    }

    #[test]
    fn serial_less_device_names_and_locks_survive_sibling_removal() {
        // Two identical serial-less keys: removing the first must not rename
        // the second, which would silently drop a client's lock on it.
        let manager = DeviceManager::new();
        {
            let mut inv = manager.monitored.lock().unwrap();
            inv.insert(1, (test_device(0x0120, None), 1));
            inv.insert(2, (test_device(0x0120, None), 2));
        }
        manager.next_revision.store(2, Ordering::Relaxed);

        let devices = manager.update_devices();
        assert_eq!(devices.len(), 2, "{devices:?}");
        let second = devices
            .keys()
            .find(|name| name.ends_with("-2"))
            .cloned()
            .expect("second device named by monitor id");
        manager.lock_device(&second, 2).unwrap();

        manager.monitored.lock().unwrap().remove(&1);
        manager.next_revision.fetch_add(1, Ordering::Relaxed);

        let devices = manager.update_devices();
        assert_eq!(devices.keys().collect::<Vec<_>>(), vec![&second]);
        assert_eq!(manager.lock_state().locked_devices.get(&second), Some(&2));
        assert_eq!(
            manager.lock_device(&second, 2).unwrap_err().status,
            "device-busy"
        );
    }

    #[test]
    fn unchanged_inventory_reuses_projection_until_removal_invalidates_it() {
        let manager = DeviceManager::new();
        manager.update_devices();
        {
            // Stand in for a projected device without requiring hardware.
            let mut state = manager.lock_state();
            state
                .devices
                .insert("123".into(), serde_json::json!({"serial": 123}));
            state.device_revisions.insert("123".into(), 1);
        }
        manager.lock_device("123", 1).unwrap();
        manager.invalidate_metadata("123", 1);

        assert_eq!(manager.device_revision("123"), Some(1));
        assert!(manager.update_devices().contains_key("123"));
        assert_eq!(manager.lock_state().locked_devices.get("123"), Some(&1));
        assert_eq!(manager.lock_state().stale_devices.get("123"), Some(&1));

        // A removal leaves no inventory entry carrying the new revision.
        // The global revision must invalidate the old projection anyway.
        manager.next_revision.fetch_add(1, Ordering::Relaxed);
        assert_eq!(manager.device_revision("123"), None);
        assert!(manager.update_devices().is_empty());
        assert!(manager.lock_state().locked_devices.is_empty());
        assert!(manager.lock_state().stale_devices.is_empty());
    }

    #[test]
    fn metadata_invalidation_and_reservation_release_are_revision_scoped() {
        let manager = DeviceManager::new();
        manager
            .lock_state()
            .device_revisions
            .insert("123".into(), 1);
        manager.lock_device("123", 1).unwrap();
        manager.invalidate_metadata("123", 2);
        assert!(manager.lock_state().stale_devices.is_empty());
        manager.invalidate_metadata("123", 1);
        assert_eq!(manager.lock_state().stale_devices.get("123"), Some(&1));
        let reservation = DeviceReservation {
            manager: Arc::clone(&manager),
            reserved: vec![("123".into(), 1)],
        };
        {
            let mut state = manager.lock_state();
            state.device_revisions.insert("123".into(), 2);
            state.locked_devices.insert("123".into(), 2);
        }
        drop(reservation);
        assert_eq!(
            manager.lock_device("123", 2).unwrap_err().status,
            "device-busy"
        );
    }

    #[test]
    fn device_locks_are_exclusive_and_revision_scoped() {
        let manager = DeviceManager::new();
        manager
            .lock_state()
            .device_revisions
            .insert("123".into(), 1);
        assert!(manager.lock_device("123", 1).is_ok());
        assert_eq!(
            manager.lock_device("123", 1).unwrap_err().status,
            "device-busy"
        );
        manager.release_device("123", 2);
        assert_eq!(
            manager.lock_device("123", 1).unwrap_err().status,
            "device-busy"
        );
        manager.release_device("123", 1);
        assert!(manager.lock_device("123", 1).is_ok());

        manager
            .lock_state()
            .device_revisions
            .insert("123".into(), 2);
        assert!(manager.lock_device("123", 1).is_err());
        manager.release_device("123", 1);
        assert!(manager.lock_device("123", 2).is_ok());
    }
}
