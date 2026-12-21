use std::collections::BTreeMap;

use pyo3::exceptions::{PyOSError, PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyBytes, PyDict, PyList};
use yubikit::cbor;
use yubikit::ctap::CtapSession;
use yubikit::ctap2::{
    BioEnrollment, ClientPin, Config, CredentialInfo, CredentialManagement, Ctap2Error, Ctap2Pin,
    Ctap2Session, Info, LargeBlobs, Permissions, PinProtocol, PublicKeyCredentialDescriptor,
    PublicKeyCredentialUserEntity, RpInfo,
};

use crate::py_bridge::{
    BoxedFidoConnection, BoxedSmartCardConnection, ctap_status_err, extract_fido_connection,
    extract_smartcard_connection, restore_fido_connection, restore_smartcard_connection,
};

// ---------------------------------------------------------------------------
// Error mapping
// ---------------------------------------------------------------------------

pub(crate) fn ctap2_err<E: std::error::Error + Send + Sync + 'static>(e: Ctap2Error<E>) -> PyErr {
    match e {
        Ctap2Error::StatusError(status) => ctap_status_err(status as u8),
        Ctap2Error::Transport(e) => PyOSError::new_err(e.to_string()),
        Ctap2Error::InvalidResponse(msg) => {
            PyValueError::new_err(format!("Invalid CTAP2 response: {msg}"))
        }
    }
}

fn ctap_err<E: std::error::Error + Send + Sync + 'static>(e: yubikit::ctap::CtapError<E>) -> PyErr {
    PyOSError::new_err(e.to_string())
}

// ---------------------------------------------------------------------------
// Keepalive / cancel helpers
// ---------------------------------------------------------------------------

fn make_keepalive_fn(on_keepalive: &Option<Py<PyAny>>) -> impl FnMut(u8) + '_ {
    move |status: u8| {
        if let Some(cb) = on_keepalive {
            Python::attach(|py| {
                let _ = cb.call1(py, (status,));
            });
        }
    }
}

pub(crate) fn make_cancel_fn(event: &Option<Py<PyAny>>) -> impl Fn() -> bool + '_ {
    move || {
        if let Some(evt) = event {
            Python::attach(|py| {
                evt.call_method0(py, "is_set")
                    .and_then(|v| v.extract::<bool>(py))
                    .unwrap_or(false)
            })
        } else {
            false
        }
    }
}

fn parse_ctap2_pin(pin: &str) -> PyResult<Ctap2Pin> {
    Ctap2Pin::new(pin).map_err(PyValueError::new_err)
}

// ---------------------------------------------------------------------------
// Info → Python dict
// ---------------------------------------------------------------------------

fn info_to_py(py: Python<'_>, info: &Info) -> PyResult<Py<PyAny>> {
    let dict = PyDict::new(py);

    dict.set_item("versions", &info.versions)?;
    dict.set_item("extensions", &info.extensions)?;
    dict.set_item("aaguid", PyBytes::new(py, info.aaguid.as_bytes()))?;
    dict.set_item("options", options_to_py(py, &info.options)?)?;
    dict.set_item("max_msg_size", info.max_msg_size)?;
    dict.set_item("pin_uv_protocols", &info.pin_uv_protocols)?;
    dict.set_item("max_creds_in_list", info.max_creds_in_list)?;
    dict.set_item("max_cred_id_length", info.max_cred_id_length)?;
    dict.set_item("transports", &info.transports)?;
    dict.set_item("algorithms", algorithms_to_py(py, info)?)?;
    dict.set_item("max_large_blob", info.max_large_blob)?;
    dict.set_item("force_pin_change", info.force_pin_change)?;
    dict.set_item("min_pin_length", info.min_pin_length)?;
    dict.set_item("firmware_version", info.firmware_version)?;
    dict.set_item("max_cred_blob_length", info.max_cred_blob_length)?;
    dict.set_item("max_rpids_for_min_pin", info.max_rpids_for_min_pin)?;
    dict.set_item(
        "preferred_platform_uv_attempts",
        info.preferred_platform_uv_attempts,
    )?;
    dict.set_item("uv_modality", info.uv_modality)?;
    dict.set_item(
        "certifications",
        certifications_to_py(py, &info.certifications)?,
    )?;
    dict.set_item("remaining_disc_creds", info.remaining_disc_creds)?;
    dict.set_item(
        "vendor_prototype_config_commands",
        &info.vendor_prototype_config_commands,
    )?;
    dict.set_item("attestation_formats", &info.attestation_formats)?;
    dict.set_item("uv_count_since_pin", info.uv_count_since_pin)?;
    dict.set_item("long_touch_for_reset", info.long_touch_for_reset)?;
    dict.set_item(
        "enc_identifier",
        info.enc_identifier
            .as_ref()
            .map(|b| PyBytes::new(py, b).into_any()),
    )?;
    dict.set_item("transports_for_reset", &info.transports_for_reset)?;
    dict.set_item("pin_complexity_policy", info.pin_complexity_policy)?;
    dict.set_item(
        "pin_complexity_policy_url",
        info.pin_complexity_policy_url
            .as_ref()
            .map(|b| PyBytes::new(py, b).into_any()),
    )?;
    dict.set_item("max_pin_length", info.max_pin_length)?;
    dict.set_item(
        "enc_cred_store_state",
        info.enc_cred_store_state
            .as_ref()
            .map(|b| PyBytes::new(py, b).into_any()),
    )?;
    dict.set_item("config_commands", &info.config_commands)?;

    Ok(dict.into())
}

fn options_to_py(py: Python<'_>, options: &BTreeMap<String, bool>) -> PyResult<Py<PyAny>> {
    let dict = PyDict::new(py);
    for (k, v) in options {
        dict.set_item(k, *v)?;
    }
    Ok(dict.into())
}

fn algorithms_to_py(py: Python<'_>, info: &Info) -> PyResult<Py<PyAny>> {
    let list = PyList::empty(py);
    for alg in &info.algorithms {
        let d = PyDict::new(py);
        d.set_item("type", alg.type_.to_string())?;
        d.set_item("alg", alg.alg)?;
        list.append(d)?;
    }
    Ok(list.into())
}

fn certifications_to_py(
    py: Python<'_>,
    certs: &BTreeMap<String, cbor::Value>,
) -> PyResult<Py<PyAny>> {
    let dict = PyDict::new(py);
    for (k, v) in certs {
        dict.set_item(k, cbor_value_to_py(py, v)?)?;
    }
    Ok(dict.into())
}

fn cbor_value_to_py(py: Python<'_>, value: &cbor::Value) -> PyResult<Py<PyAny>> {
    match value {
        cbor::Value::Int(n) => Ok(n.into_pyobject(py)?.into_any().unbind()),
        cbor::Value::Bytes(b) => Ok(PyBytes::new(py, b).into_any().unbind()),
        cbor::Value::Text(s) => Ok(s.into_pyobject(py)?.into_any().unbind()),
        cbor::Value::Bool(b) => Ok(PyBool::new(py, *b).to_owned().into_any().unbind()),
        cbor::Value::Array(arr) => {
            let list = PyList::empty(py);
            for v in arr {
                list.append(cbor_value_to_py(py, v)?)?;
            }
            Ok(list.into())
        }
        cbor::Value::Map(entries) => {
            let dict = PyDict::new(py);
            for (k, v) in entries {
                let key = cbor_value_to_py(py, k)?;
                // CBOR distinguishes integer and boolean keys; Python dictionaries do not.
                if dict.contains(key.bind(py))? {
                    return Err(PyValueError::new_err("CBOR map keys collide in Python"));
                }
                dict.set_item(key, cbor_value_to_py(py, v)?)?;
            }
            Ok(dict.into())
        }
        _ => Err(pyo3::exceptions::PyValueError::new_err(
            "Unsupported CBOR value type",
        )),
    }
}

// ---------------------------------------------------------------------------
// SmartCard-backed Ctap2Session
// ---------------------------------------------------------------------------

#[pyclass(name = "Ctap2SessionCcid", unsendable)]
pub struct PyCtap2SessionCcid {
    session: Option<Ctap2Session<BoxedSmartCardConnection>>,
    py_connection: Py<PyAny>,
}

impl PyCtap2SessionCcid {
    fn get_session(&self) -> PyResult<&Ctap2Session<BoxedSmartCardConnection>> {
        self.session
            .as_ref()
            .ok_or_else(|| PyRuntimeError::new_err("Session has been consumed by ClientPin"))
    }

    fn get_session_mut(&mut self) -> PyResult<&mut Ctap2Session<BoxedSmartCardConnection>> {
        self.session
            .as_mut()
            .ok_or_else(|| PyRuntimeError::new_err("Session has been consumed by ClientPin"))
    }

    pub fn take_session(&mut self) -> PyResult<Ctap2Session<BoxedSmartCardConnection>> {
        self.session
            .take()
            .ok_or_else(|| PyRuntimeError::new_err("Session has been consumed by ClientPin"))
    }

    pub fn restore_session(&mut self, session: Ctap2Session<BoxedSmartCardConnection>) {
        self.session = Some(session);
    }

    fn close_inner(&mut self, py: Python<'_>) -> PyResult<()> {
        if let Some(session) = self.session.take() {
            let conn = session.into_session().into_connection();
            restore_smartcard_connection(self.py_connection.bind(py), conn)?;
        }
        Ok(())
    }
}

impl Drop for PyCtap2SessionCcid {
    fn drop(&mut self) {
        Python::attach(|py| {
            if let Err(e) = self.close_inner(py) {
                e.write_unraisable(py, None);
            }
        });
    }
}

#[pymethods]
impl PyCtap2SessionCcid {
    #[new]
    #[pyo3(signature = (connection, scp_key_params=None))]
    fn new(
        connection: &Bound<'_, PyAny>,
        scp_key_params: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Self> {
        let scp_params = scp_key_params
            .map(crate::py_bridge::scp_key_params_from_py)
            .transpose()?;
        let py_connection: Py<PyAny> = connection.clone().unbind();
        let conn = extract_smartcard_connection(connection)?;
        let ctap = if let Some(scp_params) = scp_params {
            CtapSession::new_with_scp(conn, &scp_params).map_err(|(e, conn)| {
                let _ = restore_smartcard_connection(connection, conn);
                ctap_err(e)
            })?
        } else {
            CtapSession::new(conn).map_err(|(e, conn)| {
                let _ = restore_smartcard_connection(connection, conn);
                ctap_err(e)
            })?
        };
        if !ctap.has_ctap2() {
            return Err(PyRuntimeError::new_err("Device does not support CTAP2"));
        }
        Ok(Self {
            session: Some(Ctap2Session::new(ctap).map_err(|(e, ctap)| {
                let conn = ctap.into_connection();
                let _ = restore_smartcard_connection(connection, conn);
                ctap2_err(e)
            })?),
            py_connection,
        })
    }

    fn close(&mut self, py: Python<'_>) -> PyResult<()> {
        self.close_inner(py)
    }

    #[getter]
    fn version(&self) -> PyResult<(u8, u8, u8)> {
        let v = self.get_session()?.version();
        Ok((v.0, v.1, v.2))
    }

    #[pyo3(signature = (event=None, on_keepalive=None))]
    fn selection(
        &mut self,
        event: Option<Py<PyAny>>,
        on_keepalive: Option<Py<PyAny>>,
    ) -> PyResult<()> {
        let cancel_fn = make_cancel_fn(&event);
        let mut keepalive_fn = make_keepalive_fn(&on_keepalive);
        let cancel_ref: Option<&dyn Fn() -> bool> = if event.is_some() {
            Some(&cancel_fn)
        } else {
            None
        };
        let keepalive_ref: Option<&mut dyn FnMut(u8)> = if on_keepalive.is_some() {
            Some(&mut keepalive_fn)
        } else {
            None
        };
        self.get_session_mut()?
            .selection(keepalive_ref, cancel_ref)
            .map_err(ctap2_err)
    }

    fn get_info<'py>(&mut self, py: Python<'py>) -> PyResult<Py<PyAny>> {
        let info = self.get_session_mut()?.get_info().map_err(ctap2_err)?;
        info_to_py(py, &info)
    }

    #[pyo3(signature = (cmd, data=None, event=None, on_keepalive=None))]
    fn send_cbor<'py>(
        &mut self,
        py: Python<'py>,
        cmd: u8,
        data: Option<&[u8]>,
        event: Option<Py<PyAny>>,
        on_keepalive: Option<Py<PyAny>>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let cancel_fn = make_cancel_fn(&event);
        let mut keepalive_fn = make_keepalive_fn(&on_keepalive);
        let cancel_ref: Option<&dyn Fn() -> bool> = if event.is_some() {
            Some(&cancel_fn)
        } else {
            None
        };
        let keepalive_ref: Option<&mut dyn FnMut(u8)> = if on_keepalive.is_some() {
            Some(&mut keepalive_fn)
        } else {
            None
        };
        let value = self
            .get_session_mut()?
            .send_cbor(cmd, data, keepalive_ref, cancel_ref)
            .map_err(ctap2_err)?;
        let response = cbor::encode(&value);
        Ok(PyBytes::new(py, &response))
    }

    #[pyo3(signature = (event=None, on_keepalive=None))]
    fn reset(&mut self, event: Option<Py<PyAny>>, on_keepalive: Option<Py<PyAny>>) -> PyResult<()> {
        let cancel_fn = make_cancel_fn(&event);
        let mut keepalive_fn = make_keepalive_fn(&on_keepalive);
        let cancel_ref: Option<&dyn Fn() -> bool> = if event.is_some() {
            Some(&cancel_fn)
        } else {
            None
        };
        let keepalive_ref: Option<&mut dyn FnMut(u8)> = if on_keepalive.is_some() {
            Some(&mut keepalive_fn)
        } else {
            None
        };
        self.get_session_mut()?
            .reset(keepalive_ref, cancel_ref)
            .map_err(ctap2_err)
    }
}

#[pyclass(name = "Ctap2SessionFido", unsendable)]
pub struct PyCtap2SessionFido {
    session: Option<Ctap2Session<BoxedFidoConnection>>,
    py_connection: Py<PyAny>,
}

impl PyCtap2SessionFido {
    fn get_session(&self) -> PyResult<&Ctap2Session<BoxedFidoConnection>> {
        self.session
            .as_ref()
            .ok_or_else(|| PyRuntimeError::new_err("Session has been consumed by ClientPin"))
    }

    fn get_session_mut(&mut self) -> PyResult<&mut Ctap2Session<BoxedFidoConnection>> {
        self.session
            .as_mut()
            .ok_or_else(|| PyRuntimeError::new_err("Session has been consumed by ClientPin"))
    }

    pub fn take_session(&mut self) -> PyResult<Ctap2Session<BoxedFidoConnection>> {
        self.session
            .take()
            .ok_or_else(|| PyRuntimeError::new_err("Session has been consumed by ClientPin"))
    }

    pub fn restore_session(&mut self, session: Ctap2Session<BoxedFidoConnection>) {
        self.session = Some(session);
    }

    fn close_inner(&mut self, py: Python<'_>) -> PyResult<()> {
        if let Some(session) = self.session.take() {
            let conn = session.into_session().into_connection();
            restore_fido_connection(self.py_connection.bind(py), conn)?;
        }
        Ok(())
    }
}

impl Drop for PyCtap2SessionFido {
    fn drop(&mut self) {
        Python::attach(|py| {
            if let Err(e) = self.close_inner(py) {
                e.write_unraisable(py, None);
            }
        });
    }
}

#[pymethods]
impl PyCtap2SessionFido {
    #[new]
    fn new(connection: &Bound<'_, PyAny>) -> PyResult<Self> {
        let py_connection: Py<PyAny> = connection.clone().unbind();
        let conn = extract_fido_connection(connection)?;
        let ctap = CtapSession::new_fido(conn).map_err(|(e, conn)| {
            let _ = restore_fido_connection(connection, conn);
            ctap_err(e)
        })?;
        if !ctap.has_ctap2() {
            return Err(PyRuntimeError::new_err("Device does not support CTAP2"));
        }
        Ok(Self {
            session: Some(Ctap2Session::new(ctap).map_err(|(e, ctap)| {
                let conn = ctap.into_connection();
                let _ = restore_fido_connection(connection, conn);
                ctap2_err(e)
            })?),
            py_connection,
        })
    }

    fn close(&mut self, py: Python<'_>) -> PyResult<()> {
        self.close_inner(py)
    }

    #[getter]
    fn version(&self) -> PyResult<(u8, u8, u8)> {
        let v = self.get_session()?.version();
        Ok((v.0, v.1, v.2))
    }

    #[pyo3(signature = (event=None, on_keepalive=None))]
    fn selection(
        &mut self,
        event: Option<Py<PyAny>>,
        on_keepalive: Option<Py<PyAny>>,
    ) -> PyResult<()> {
        let cancel_fn = make_cancel_fn(&event);
        let mut keepalive_fn = make_keepalive_fn(&on_keepalive);
        let cancel_ref: Option<&dyn Fn() -> bool> = if event.is_some() {
            Some(&cancel_fn)
        } else {
            None
        };
        let keepalive_ref: Option<&mut dyn FnMut(u8)> = if on_keepalive.is_some() {
            Some(&mut keepalive_fn)
        } else {
            None
        };
        self.get_session_mut()?
            .selection(keepalive_ref, cancel_ref)
            .map_err(ctap2_err)
    }

    fn get_info<'py>(&mut self, py: Python<'py>) -> PyResult<Py<PyAny>> {
        let info = self.get_session_mut()?.get_info().map_err(ctap2_err)?;
        info_to_py(py, &info)
    }

    #[pyo3(signature = (cmd, data=None, event=None, on_keepalive=None))]
    fn send_cbor<'py>(
        &mut self,
        py: Python<'py>,
        cmd: u8,
        data: Option<&[u8]>,
        event: Option<Py<PyAny>>,
        on_keepalive: Option<Py<PyAny>>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let cancel_fn = make_cancel_fn(&event);
        let mut keepalive_fn = make_keepalive_fn(&on_keepalive);
        let cancel_ref: Option<&dyn Fn() -> bool> = if event.is_some() {
            Some(&cancel_fn)
        } else {
            None
        };
        let keepalive_ref: Option<&mut dyn FnMut(u8)> = if on_keepalive.is_some() {
            Some(&mut keepalive_fn)
        } else {
            None
        };
        let value = self
            .get_session_mut()?
            .send_cbor(cmd, data, keepalive_ref, cancel_ref)
            .map_err(ctap2_err)?;
        let response = cbor::encode(&value);
        Ok(PyBytes::new(py, &response))
    }

    #[pyo3(signature = (event=None, on_keepalive=None))]
    fn reset(&mut self, event: Option<Py<PyAny>>, on_keepalive: Option<Py<PyAny>>) -> PyResult<()> {
        let cancel_fn = make_cancel_fn(&event);
        let mut keepalive_fn = make_keepalive_fn(&on_keepalive);
        let cancel_ref: Option<&dyn Fn() -> bool> = if event.is_some() {
            Some(&cancel_fn)
        } else {
            None
        };
        let keepalive_ref: Option<&mut dyn FnMut(u8)> = if on_keepalive.is_some() {
            Some(&mut keepalive_fn)
        } else {
            None
        };
        self.get_session_mut()?
            .reset(keepalive_ref, cancel_ref)
            .map_err(ctap2_err)
    }
}

// ---------------------------------------------------------------------------
// PinProtocol PyO3 wrapper
// ---------------------------------------------------------------------------

#[pyclass(name = "PinProtocol", unsendable)]
pub struct PyPinProtocol {
    inner: PinProtocol,
}

#[pymethods]
impl PyPinProtocol {
    #[new]
    fn new(version: u32) -> PyResult<Self> {
        let inner = match version {
            1 => PinProtocol::V1,
            2 => PinProtocol::V2,
            _ => {
                return Err(PyValueError::new_err(format!(
                    "Unsupported PIN protocol version: {version}"
                )));
            }
        };
        Ok(Self { inner })
    }

    #[getter]
    fn version(&self) -> u32 {
        self.inner.version()
    }
}

impl PyPinProtocol {
    pub fn protocol(&self) -> PinProtocol {
        self.inner
    }
}

// ---------------------------------------------------------------------------
// SmartCard-backed ClientPin
// ---------------------------------------------------------------------------

#[pyclass(name = "ClientPinCcid", unsendable)]
pub struct PyClientPinCcid {
    inner: Option<ClientPin<BoxedSmartCardConnection>>,
}

impl PyClientPinCcid {
    fn get(&self) -> PyResult<&ClientPin<BoxedSmartCardConnection>> {
        self.inner
            .as_ref()
            .ok_or_else(|| PyRuntimeError::new_err("ClientPin has been closed"))
    }

    fn get_mut(&mut self) -> PyResult<&mut ClientPin<BoxedSmartCardConnection>> {
        self.inner
            .as_mut()
            .ok_or_else(|| PyRuntimeError::new_err("ClientPin has been closed"))
    }
}

#[pymethods]
impl PyClientPinCcid {
    #[new]
    #[pyo3(signature = (session, protocol=None))]
    fn new(session: &mut PyCtap2SessionCcid, protocol: Option<&PyPinProtocol>) -> PyResult<Self> {
        let ctap2 = session.take_session()?;
        let inner = if let Some(proto) = protocol {
            ClientPin::new_with_protocol(ctap2, proto.protocol())
        } else {
            match ClientPin::new(ctap2) {
                Ok(pin) => pin,
                Err((e, s)) => {
                    session.restore_session(s);
                    return Err(ctap2_err(e));
                }
            }
        };
        Ok(Self { inner: Some(inner) })
    }

    /// Close this ClientPin and restore the session back to the given
    /// Ctap2Session object, allowing it to be reused.
    fn close(&mut self, session: &mut PyCtap2SessionCcid) -> PyResult<()> {
        let pin = self
            .inner
            .take()
            .ok_or_else(|| PyRuntimeError::new_err("ClientPin has been closed"))?;
        session.restore_session(pin.into_session());
        Ok(())
    }

    #[getter]
    fn protocol(&self) -> PyResult<PyPinProtocol> {
        Ok(PyPinProtocol {
            inner: self.get()?.protocol(),
        })
    }

    fn get_pin_retries(&mut self) -> PyResult<(u32, Option<u32>)> {
        self.get_mut()?.get_pin_retries().map_err(ctap2_err)
    }

    fn get_uv_retries(&mut self) -> PyResult<u32> {
        self.get_mut()?.get_uv_retries().map_err(ctap2_err)
    }

    fn set_pin(&mut self, pin: &str) -> PyResult<()> {
        let pin = parse_ctap2_pin(pin)?;
        self.get_mut()?.set_pin(&pin).map_err(ctap2_err)
    }

    fn change_pin(&mut self, old_pin: &str, new_pin: &str) -> PyResult<()> {
        let old_pin = parse_ctap2_pin(old_pin)?;
        let new_pin = parse_ctap2_pin(new_pin)?;
        self.get_mut()?
            .change_pin(&old_pin, &new_pin)
            .map_err(ctap2_err)
    }

    #[pyo3(signature = (pin, permissions=None, permissions_rpid=None))]
    fn get_pin_token<'py>(
        &mut self,
        py: Python<'py>,
        pin: &str,
        permissions: Option<u8>,
        permissions_rpid: Option<&str>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let pin = parse_ctap2_pin(pin)?;
        let perms = permissions.map(Permissions::new);
        let token = self
            .get_mut()?
            .get_pin_token(&pin, perms, permissions_rpid)
            .map_err(ctap2_err)?;
        Ok(PyBytes::new(py, &token))
    }

    #[pyo3(signature = (permissions=None, permissions_rpid=None, event=None, on_keepalive=None))]
    fn get_uv_token<'py>(
        &mut self,
        py: Python<'py>,
        permissions: Option<u8>,
        permissions_rpid: Option<&str>,
        event: Option<Py<PyAny>>,
        on_keepalive: Option<Py<PyAny>>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let perms = permissions.map(Permissions::new);
        let cancel_fn = make_cancel_fn(&event);
        let mut keepalive_fn = make_keepalive_fn(&on_keepalive);
        let cancel_ref: Option<&dyn Fn() -> bool> = if event.is_some() {
            Some(&cancel_fn)
        } else {
            None
        };
        let keepalive_ref: Option<&mut dyn FnMut(u8)> = if on_keepalive.is_some() {
            Some(&mut keepalive_fn)
        } else {
            None
        };
        let token = self
            .get_mut()?
            .get_uv_token(perms, permissions_rpid, keepalive_ref, cancel_ref)
            .map_err(ctap2_err)?;
        Ok(PyBytes::new(py, &token))
    }
}

// ---------------------------------------------------------------------------
// FIDO HID-backed ClientPin
// ---------------------------------------------------------------------------

#[pyclass(name = "ClientPinFido", unsendable)]
pub struct PyClientPinFido {
    inner: Option<ClientPin<BoxedFidoConnection>>,
}

impl PyClientPinFido {
    fn get(&self) -> PyResult<&ClientPin<BoxedFidoConnection>> {
        self.inner
            .as_ref()
            .ok_or_else(|| PyRuntimeError::new_err("ClientPinFido has been closed"))
    }

    fn get_mut(&mut self) -> PyResult<&mut ClientPin<BoxedFidoConnection>> {
        self.inner
            .as_mut()
            .ok_or_else(|| PyRuntimeError::new_err("ClientPinFido has been closed"))
    }
}

#[pymethods]
impl PyClientPinFido {
    #[new]
    #[pyo3(signature = (session, protocol=None))]
    fn new(session: &mut PyCtap2SessionFido, protocol: Option<&PyPinProtocol>) -> PyResult<Self> {
        let ctap2 = session.take_session()?;
        let inner = if let Some(proto) = protocol {
            ClientPin::new_with_protocol(ctap2, proto.protocol())
        } else {
            match ClientPin::new(ctap2) {
                Ok(pin) => pin,
                Err((e, s)) => {
                    session.restore_session(s);
                    return Err(ctap2_err(e));
                }
            }
        };
        Ok(Self { inner: Some(inner) })
    }

    /// Close this ClientPinFido and restore the session back to the given
    /// Ctap2FidoSession object, allowing it to be reused.
    fn close(&mut self, session: &mut PyCtap2SessionFido) -> PyResult<()> {
        let pin = self
            .inner
            .take()
            .ok_or_else(|| PyRuntimeError::new_err("ClientPinFido has been closed"))?;
        session.restore_session(pin.into_session());
        Ok(())
    }

    #[getter]
    fn protocol(&self) -> PyResult<PyPinProtocol> {
        Ok(PyPinProtocol {
            inner: self.get()?.protocol(),
        })
    }

    fn get_pin_retries(&mut self) -> PyResult<(u32, Option<u32>)> {
        self.get_mut()?.get_pin_retries().map_err(ctap2_err)
    }

    fn get_uv_retries(&mut self) -> PyResult<u32> {
        self.get_mut()?.get_uv_retries().map_err(ctap2_err)
    }

    fn set_pin(&mut self, pin: &str) -> PyResult<()> {
        let pin = parse_ctap2_pin(pin)?;
        self.get_mut()?.set_pin(&pin).map_err(ctap2_err)
    }

    fn change_pin(&mut self, old_pin: &str, new_pin: &str) -> PyResult<()> {
        let old_pin = parse_ctap2_pin(old_pin)?;
        let new_pin = parse_ctap2_pin(new_pin)?;
        self.get_mut()?
            .change_pin(&old_pin, &new_pin)
            .map_err(ctap2_err)
    }

    #[pyo3(signature = (pin, permissions=None, permissions_rpid=None))]
    fn get_pin_token<'py>(
        &mut self,
        py: Python<'py>,
        pin: &str,
        permissions: Option<u8>,
        permissions_rpid: Option<&str>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let pin = parse_ctap2_pin(pin)?;
        let perms = permissions.map(Permissions::new);
        let token = self
            .get_mut()?
            .get_pin_token(&pin, perms, permissions_rpid)
            .map_err(ctap2_err)?;
        Ok(PyBytes::new(py, &token))
    }

    #[pyo3(signature = (permissions=None, permissions_rpid=None, event=None, on_keepalive=None))]
    fn get_uv_token<'py>(
        &mut self,
        py: Python<'py>,
        permissions: Option<u8>,
        permissions_rpid: Option<&str>,
        event: Option<Py<PyAny>>,
        on_keepalive: Option<Py<PyAny>>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let perms = permissions.map(Permissions::new);
        let cancel_fn = make_cancel_fn(&event);
        let mut keepalive_fn = make_keepalive_fn(&on_keepalive);
        let cancel_ref: Option<&dyn Fn() -> bool> = if event.is_some() {
            Some(&cancel_fn)
        } else {
            None
        };
        let keepalive_ref: Option<&mut dyn FnMut(u8)> = if on_keepalive.is_some() {
            Some(&mut keepalive_fn)
        } else {
            None
        };
        let token = self
            .get_mut()?
            .get_uv_token(perms, permissions_rpid, keepalive_ref, cancel_ref)
            .map_err(ctap2_err)?;
        Ok(PyBytes::new(py, &token))
    }
}

// ---------------------------------------------------------------------------
// Helper: typed CTAP2 results → Python dicts
// ---------------------------------------------------------------------------

fn rp_info_to_py(py: Python<'_>, info: &RpInfo) -> PyResult<Py<PyAny>> {
    let dict = PyDict::new(py);
    let rp_dict = PyDict::new(py);
    rp_dict.set_item("id", &info.rp.id)?;
    if let Some(name) = &info.rp.name {
        rp_dict.set_item("name", name)?;
    }
    dict.set_item(3u32, rp_dict)?;
    dict.set_item(4u32, PyBytes::new(py, &info.rp_id_hash))?;
    Ok(dict.into())
}

fn credential_info_to_py(py: Python<'_>, info: &CredentialInfo) -> PyResult<Py<PyAny>> {
    let dict = PyDict::new(py);
    let user_dict = PyDict::new(py);
    user_dict.set_item("id", PyBytes::new(py, &info.user.id))?;
    if let Some(name) = &info.user.name {
        user_dict.set_item("name", name)?;
    }
    if let Some(dn) = &info.user.display_name {
        user_dict.set_item("displayName", dn)?;
    }
    dict.set_item(6u32, user_dict)?;
    let cred_dict = PyDict::new(py);
    cred_dict.set_item("type", info.credential_id.type_.to_string())?;
    cred_dict.set_item("id", PyBytes::new(py, &info.credential_id.id))?;
    dict.set_item(7u32, cred_dict)?;
    dict.set_item(8u32, cbor_value_to_py(py, &info.public_key)?)?;
    if let Some(cp) = info.cred_protect {
        dict.set_item(0x0Au32, cp)?;
    }
    if let Some(lbk) = &info.large_blob_key {
        dict.set_item(0x0Bu32, PyBytes::new(py, lbk))?;
    }
    if let Some(tp) = info.third_party_payment {
        dict.set_item(0x0Cu32, tp)?;
    }
    Ok(dict.into())
}

fn py_to_credential_descriptor(obj: &Bound<'_, PyAny>) -> PyResult<PublicKeyCredentialDescriptor> {
    let dict = obj.cast::<PyDict>()?;
    let id = dict
        .get_item("id")?
        .ok_or_else(|| PyValueError::new_err("credential descriptor missing 'id'"))?
        .extract::<Vec<u8>>()?;
    Ok(PublicKeyCredentialDescriptor {
        type_: yubikit::webauthn::PublicKeyCredentialType::PublicKey,
        id,
        transports: None,
    })
}

fn py_to_user_entity(obj: &Bound<'_, PyAny>) -> PyResult<PublicKeyCredentialUserEntity> {
    let dict = obj.cast::<PyDict>()?;
    let id = dict
        .get_item("id")?
        .ok_or_else(|| PyValueError::new_err("user entity missing 'id'"))?
        .extract::<Vec<u8>>()?;
    let name = dict
        .get_item("name")?
        .map(|v| v.extract::<String>())
        .transpose()?;
    let display_name = dict
        .get_item("displayName")?
        .map(|v| v.extract::<String>())
        .transpose()?;
    Ok(PublicKeyCredentialUserEntity {
        id,
        name,
        display_name,
    })
}

fn enroll_sample_result_to_py(
    py: Python<'_>,
    result: &yubikit::ctap2::EnrollSampleResult,
) -> PyResult<Py<PyAny>> {
    let dict = PyDict::new(py);
    dict.set_item(4u32, PyBytes::new(py, &result.template_id))?;
    dict.set_item(5u32, result.last_sample_status)?;
    dict.set_item(6u32, result.remaining_samples)?;
    Ok(dict.into())
}

fn fingerprint_templates_to_py(
    py: Python<'_>,
    templates: &[yubikit::ctap2::FingerprintTemplate],
) -> PyResult<Py<PyAny>> {
    let dict = PyDict::new(py);
    let list = PyList::empty(py);
    for t in templates {
        let entry = PyDict::new(py);
        entry.set_item(1u32, PyBytes::new(py, &t.id))?;
        if let Some(name) = &t.name {
            entry.set_item(2u32, name)?;
        }
        list.append(entry)?;
    }
    dict.set_item(7u32, list)?;
    Ok(dict.into())
}

// ---------------------------------------------------------------------------
// SmartCard-backed CredentialManagement
// ---------------------------------------------------------------------------

#[pyclass(name = "CredentialManagementCcid", unsendable)]
pub struct PyCredentialManagementCcid {
    inner: Option<CredentialManagement<BoxedSmartCardConnection>>,
}

impl PyCredentialManagementCcid {
    fn get_mut(&mut self) -> PyResult<&mut CredentialManagement<BoxedSmartCardConnection>> {
        self.inner
            .as_mut()
            .ok_or_else(|| PyRuntimeError::new_err("CredentialManagement has been closed"))
    }
}

#[pymethods]
impl PyCredentialManagementCcid {
    #[new]
    fn new(
        session: &mut PyCtap2SessionCcid,
        protocol: &PyPinProtocol,
        pin_token: &[u8],
    ) -> PyResult<Self> {
        let ctap2 = session.take_session()?;
        let inner = match CredentialManagement::new(ctap2, protocol.protocol(), pin_token.to_vec())
        {
            Ok(cm) => cm,
            Err((e, s)) => {
                session.restore_session(s);
                return Err(ctap2_err(e));
            }
        };
        Ok(Self { inner: Some(inner) })
    }

    /// Close this CredentialManagement and restore the session back to the
    /// given Ctap2Session object, allowing it to be reused.
    fn close(&mut self, session: &mut PyCtap2SessionCcid) -> PyResult<()> {
        let cm = self
            .inner
            .take()
            .ok_or_else(|| PyRuntimeError::new_err("CredentialManagement has been closed"))?;
        session.restore_session(cm.into_session());
        Ok(())
    }

    #[getter]
    fn is_update_supported(&self) -> PyResult<bool> {
        Ok(self
            .inner
            .as_ref()
            .ok_or_else(|| PyRuntimeError::new_err("CredentialManagement has been closed"))?
            .is_update_supported())
    }

    fn get_metadata(&mut self) -> PyResult<(u32, u32)> {
        self.get_mut()?.get_metadata().map_err(ctap2_err)
    }

    fn enumerate_rps<'py>(&mut self, py: Python<'py>) -> PyResult<Py<PyAny>> {
        let rps = self.get_mut()?.enumerate_rps().map_err(ctap2_err)?;
        let list = PyList::empty(py);
        for rp in &rps {
            list.append(rp_info_to_py(py, rp)?)?;
        }
        Ok(list.into())
    }

    fn enumerate_creds<'py>(&mut self, py: Python<'py>, rp_id_hash: &[u8]) -> PyResult<Py<PyAny>> {
        let creds = self
            .get_mut()?
            .enumerate_creds(rp_id_hash)
            .map_err(ctap2_err)?;
        let list = PyList::empty(py);
        for cred in &creds {
            list.append(credential_info_to_py(py, cred)?)?;
        }
        Ok(list.into())
    }

    fn delete_cred(&mut self, credential_id: &Bound<'_, PyAny>) -> PyResult<()> {
        let desc = py_to_credential_descriptor(credential_id)?;
        self.get_mut()?.delete_cred(&desc).map_err(ctap2_err)
    }

    fn update_user_info(
        &mut self,
        credential_id: &Bound<'_, PyAny>,
        user: &Bound<'_, PyAny>,
    ) -> PyResult<()> {
        let cred = py_to_credential_descriptor(credential_id)?;
        let user = py_to_user_entity(user)?;
        self.get_mut()?
            .update_user_info(&cred, &user)
            .map_err(ctap2_err)
    }
}

// ---------------------------------------------------------------------------
// FIDO HID-backed CredentialManagement
// ---------------------------------------------------------------------------

#[pyclass(name = "CredentialManagementFido", unsendable)]
pub struct PyCredentialManagementFido {
    inner: Option<CredentialManagement<BoxedFidoConnection>>,
}

impl PyCredentialManagementFido {
    fn get_mut(&mut self) -> PyResult<&mut CredentialManagement<BoxedFidoConnection>> {
        self.inner
            .as_mut()
            .ok_or_else(|| PyRuntimeError::new_err("CredentialManagementFido has been closed"))
    }
}

#[pymethods]
impl PyCredentialManagementFido {
    #[new]
    fn new(
        session: &mut PyCtap2SessionFido,
        protocol: &PyPinProtocol,
        pin_token: &[u8],
    ) -> PyResult<Self> {
        let ctap2 = session.take_session()?;
        let inner = match CredentialManagement::new(ctap2, protocol.protocol(), pin_token.to_vec())
        {
            Ok(cm) => cm,
            Err((e, s)) => {
                session.restore_session(s);
                return Err(ctap2_err(e));
            }
        };
        Ok(Self { inner: Some(inner) })
    }

    /// Close this CredentialManagementFido and restore the session back to the
    /// given Ctap2FidoSession object, allowing it to be reused.
    fn close(&mut self, session: &mut PyCtap2SessionFido) -> PyResult<()> {
        let cm = self
            .inner
            .take()
            .ok_or_else(|| PyRuntimeError::new_err("CredentialManagementFido has been closed"))?;
        session.restore_session(cm.into_session());
        Ok(())
    }

    #[getter]
    fn is_update_supported(&self) -> PyResult<bool> {
        Ok(self
            .inner
            .as_ref()
            .ok_or_else(|| PyRuntimeError::new_err("CredentialManagementFido has been closed"))?
            .is_update_supported())
    }

    fn get_metadata(&mut self) -> PyResult<(u32, u32)> {
        self.get_mut()?.get_metadata().map_err(ctap2_err)
    }

    fn enumerate_rps<'py>(&mut self, py: Python<'py>) -> PyResult<Py<PyAny>> {
        let rps = self.get_mut()?.enumerate_rps().map_err(ctap2_err)?;
        let list = PyList::empty(py);
        for rp in &rps {
            list.append(rp_info_to_py(py, rp)?)?;
        }
        Ok(list.into())
    }

    fn enumerate_creds<'py>(&mut self, py: Python<'py>, rp_id_hash: &[u8]) -> PyResult<Py<PyAny>> {
        let creds = self
            .get_mut()?
            .enumerate_creds(rp_id_hash)
            .map_err(ctap2_err)?;
        let list = PyList::empty(py);
        for cred in &creds {
            list.append(credential_info_to_py(py, cred)?)?;
        }
        Ok(list.into())
    }

    fn delete_cred(&mut self, credential_id: &Bound<'_, PyAny>) -> PyResult<()> {
        let desc = py_to_credential_descriptor(credential_id)?;
        self.get_mut()?.delete_cred(&desc).map_err(ctap2_err)
    }

    fn update_user_info(
        &mut self,
        credential_id: &Bound<'_, PyAny>,
        user: &Bound<'_, PyAny>,
    ) -> PyResult<()> {
        let cred = py_to_credential_descriptor(credential_id)?;
        let user = py_to_user_entity(user)?;
        self.get_mut()?
            .update_user_info(&cred, &user)
            .map_err(ctap2_err)
    }
}

// ---------------------------------------------------------------------------
// SmartCard-backed Config
// ---------------------------------------------------------------------------

#[pyclass(name = "ConfigCcid", unsendable)]
pub struct PyConfigCcid {
    inner: Option<Config<BoxedSmartCardConnection>>,
}

impl PyConfigCcid {
    fn get_mut(&mut self) -> PyResult<&mut Config<BoxedSmartCardConnection>> {
        self.inner
            .as_mut()
            .ok_or_else(|| PyRuntimeError::new_err("Config has been closed"))
    }
}

#[pymethods]
impl PyConfigCcid {
    #[new]
    fn new(
        session: &mut PyCtap2SessionCcid,
        protocol: &PyPinProtocol,
        pin_token: &[u8],
    ) -> PyResult<Self> {
        let ctap2 = session.take_session()?;
        let inner = match Config::new(ctap2, protocol.protocol(), pin_token.to_vec()) {
            Ok(cfg) => cfg,
            Err((e, s)) => {
                session.restore_session(s);
                return Err(ctap2_err(e));
            }
        };
        Ok(Self { inner: Some(inner) })
    }

    fn close(&mut self, session: &mut PyCtap2SessionCcid) -> PyResult<()> {
        let cfg = self
            .inner
            .take()
            .ok_or_else(|| PyRuntimeError::new_err("Config has been closed"))?;
        session.restore_session(cfg.into_session());
        Ok(())
    }

    fn enable_enterprise_attestation(&mut self) -> PyResult<()> {
        self.get_mut()?
            .enable_enterprise_attestation()
            .map_err(ctap2_err)
    }

    fn toggle_always_uv(&mut self) -> PyResult<()> {
        self.get_mut()?.toggle_always_uv().map_err(ctap2_err)
    }

    #[pyo3(signature = (min_pin_length=None, rp_ids=None, force_change_pin=false))]
    fn set_min_pin_length(
        &mut self,
        min_pin_length: Option<u32>,
        rp_ids: Option<Vec<String>>,
        force_change_pin: bool,
    ) -> PyResult<()> {
        self.get_mut()?
            .set_min_pin_length(min_pin_length, rp_ids.as_deref(), force_change_pin)
            .map_err(ctap2_err)
    }
}

// ---------------------------------------------------------------------------
// FIDO HID-backed Config
// ---------------------------------------------------------------------------

#[pyclass(name = "ConfigFido", unsendable)]
pub struct PyConfigFido {
    inner: Option<Config<BoxedFidoConnection>>,
}

impl PyConfigFido {
    fn get_mut(&mut self) -> PyResult<&mut Config<BoxedFidoConnection>> {
        self.inner
            .as_mut()
            .ok_or_else(|| PyRuntimeError::new_err("ConfigFido has been closed"))
    }
}

#[pymethods]
impl PyConfigFido {
    #[new]
    fn new(
        session: &mut PyCtap2SessionFido,
        protocol: &PyPinProtocol,
        pin_token: &[u8],
    ) -> PyResult<Self> {
        let ctap2 = session.take_session()?;
        let inner = match Config::new(ctap2, protocol.protocol(), pin_token.to_vec()) {
            Ok(cfg) => cfg,
            Err((e, s)) => {
                session.restore_session(s);
                return Err(ctap2_err(e));
            }
        };
        Ok(Self { inner: Some(inner) })
    }

    fn close(&mut self, session: &mut PyCtap2SessionFido) -> PyResult<()> {
        let cfg = self
            .inner
            .take()
            .ok_or_else(|| PyRuntimeError::new_err("ConfigFido has been closed"))?;
        session.restore_session(cfg.into_session());
        Ok(())
    }

    fn enable_enterprise_attestation(&mut self) -> PyResult<()> {
        self.get_mut()?
            .enable_enterprise_attestation()
            .map_err(ctap2_err)
    }

    fn toggle_always_uv(&mut self) -> PyResult<()> {
        self.get_mut()?.toggle_always_uv().map_err(ctap2_err)
    }

    #[pyo3(signature = (min_pin_length=None, rp_ids=None, force_change_pin=false))]
    fn set_min_pin_length(
        &mut self,
        min_pin_length: Option<u32>,
        rp_ids: Option<Vec<String>>,
        force_change_pin: bool,
    ) -> PyResult<()> {
        self.get_mut()?
            .set_min_pin_length(min_pin_length, rp_ids.as_deref(), force_change_pin)
            .map_err(ctap2_err)
    }
}

// ---------------------------------------------------------------------------
// SmartCard-backed BioEnrollment
// ---------------------------------------------------------------------------

#[pyclass(name = "BioEnrollmentCcid", unsendable)]
pub struct PyBioEnrollmentCcid {
    inner: Option<BioEnrollment<BoxedSmartCardConnection>>,
}

impl PyBioEnrollmentCcid {
    fn get_mut(&mut self) -> PyResult<&mut BioEnrollment<BoxedSmartCardConnection>> {
        self.inner
            .as_mut()
            .ok_or_else(|| PyRuntimeError::new_err("BioEnrollment has been closed"))
    }
}

#[pymethods]
impl PyBioEnrollmentCcid {
    #[new]
    fn new(
        session: &mut PyCtap2SessionCcid,
        protocol: &PyPinProtocol,
        pin_token: &[u8],
    ) -> PyResult<Self> {
        let ctap2 = session.take_session()?;
        let inner = match BioEnrollment::new(ctap2, protocol.protocol(), pin_token.to_vec()) {
            Ok(bio) => bio,
            Err((e, s)) => {
                session.restore_session(s);
                return Err(ctap2_err(e));
            }
        };
        Ok(Self { inner: Some(inner) })
    }

    fn close(&mut self, session: &mut PyCtap2SessionCcid) -> PyResult<()> {
        let bio = self
            .inner
            .take()
            .ok_or_else(|| PyRuntimeError::new_err("BioEnrollment has been closed"))?;
        session.restore_session(bio.into_session());
        Ok(())
    }

    fn get_fingerprint_sensor_info<'py>(&mut self, py: Python<'py>) -> PyResult<Py<PyAny>> {
        let info = self
            .get_mut()?
            .get_fingerprint_sensor_info()
            .map_err(ctap2_err)?;
        let dict = PyDict::new(py);
        dict.set_item(2u32, info.fingerprint_kind)?;
        dict.set_item(3u32, info.max_capture_samples_required_for_enroll)?;
        Ok(dict.into())
    }

    #[pyo3(signature = (timeout=None, event=None, on_keepalive=None))]
    fn enroll_begin<'py>(
        &mut self,
        py: Python<'py>,
        timeout: Option<u32>,
        event: Option<Py<PyAny>>,
        on_keepalive: Option<Py<PyAny>>,
    ) -> PyResult<Py<PyAny>> {
        let cancel_fn = make_cancel_fn(&event);
        let mut keepalive_fn = make_keepalive_fn(&on_keepalive);
        let cancel_ref: Option<&dyn Fn() -> bool> = if event.is_some() {
            Some(&cancel_fn)
        } else {
            None
        };
        let keepalive_ref: Option<&mut dyn FnMut(u8)> = if on_keepalive.is_some() {
            Some(&mut keepalive_fn)
        } else {
            None
        };
        let result = self
            .get_mut()?
            .enroll_begin(timeout, keepalive_ref, cancel_ref)
            .map_err(ctap2_err)?;
        enroll_sample_result_to_py(py, &result)
    }

    #[pyo3(signature = (template_id, timeout=None, event=None, on_keepalive=None))]
    fn enroll_capture_next<'py>(
        &mut self,
        py: Python<'py>,
        template_id: &[u8],
        timeout: Option<u32>,
        event: Option<Py<PyAny>>,
        on_keepalive: Option<Py<PyAny>>,
    ) -> PyResult<Py<PyAny>> {
        let cancel_fn = make_cancel_fn(&event);
        let mut keepalive_fn = make_keepalive_fn(&on_keepalive);
        let cancel_ref: Option<&dyn Fn() -> bool> = if event.is_some() {
            Some(&cancel_fn)
        } else {
            None
        };
        let keepalive_ref: Option<&mut dyn FnMut(u8)> = if on_keepalive.is_some() {
            Some(&mut keepalive_fn)
        } else {
            None
        };
        let result = self
            .get_mut()?
            .enroll_capture_next(template_id, timeout, keepalive_ref, cancel_ref)
            .map_err(ctap2_err)?;
        enroll_sample_result_to_py(py, &result)
    }

    fn enroll_cancel(&mut self) -> PyResult<()> {
        self.get_mut()?.enroll_cancel().map_err(ctap2_err)
    }

    fn enumerate_enrollments<'py>(&mut self, py: Python<'py>) -> PyResult<Py<PyAny>> {
        let templates = self.get_mut()?.enumerate_enrollments().map_err(ctap2_err)?;
        fingerprint_templates_to_py(py, &templates)
    }

    fn set_name(&mut self, template_id: &[u8], name: &str) -> PyResult<()> {
        self.get_mut()?
            .set_name(template_id, name)
            .map_err(ctap2_err)
    }

    fn remove_enrollment(&mut self, template_id: &[u8]) -> PyResult<()> {
        self.get_mut()?
            .remove_enrollment(template_id)
            .map_err(ctap2_err)
    }
}

// ---------------------------------------------------------------------------
// FIDO HID-backed BioEnrollment
// ---------------------------------------------------------------------------

#[pyclass(name = "BioEnrollmentFido", unsendable)]
pub struct PyBioEnrollmentFido {
    inner: Option<BioEnrollment<BoxedFidoConnection>>,
}

impl PyBioEnrollmentFido {
    fn get_mut(&mut self) -> PyResult<&mut BioEnrollment<BoxedFidoConnection>> {
        self.inner
            .as_mut()
            .ok_or_else(|| PyRuntimeError::new_err("BioEnrollmentFido has been closed"))
    }
}

#[pymethods]
impl PyBioEnrollmentFido {
    #[new]
    fn new(
        session: &mut PyCtap2SessionFido,
        protocol: &PyPinProtocol,
        pin_token: &[u8],
    ) -> PyResult<Self> {
        let ctap2 = session.take_session()?;
        let inner = match BioEnrollment::new(ctap2, protocol.protocol(), pin_token.to_vec()) {
            Ok(bio) => bio,
            Err((e, s)) => {
                session.restore_session(s);
                return Err(ctap2_err(e));
            }
        };
        Ok(Self { inner: Some(inner) })
    }

    fn close(&mut self, session: &mut PyCtap2SessionFido) -> PyResult<()> {
        let bio = self
            .inner
            .take()
            .ok_or_else(|| PyRuntimeError::new_err("BioEnrollmentFido has been closed"))?;
        session.restore_session(bio.into_session());
        Ok(())
    }

    fn get_fingerprint_sensor_info<'py>(&mut self, py: Python<'py>) -> PyResult<Py<PyAny>> {
        let info = self
            .get_mut()?
            .get_fingerprint_sensor_info()
            .map_err(ctap2_err)?;
        let dict = PyDict::new(py);
        dict.set_item(2u32, info.fingerprint_kind)?;
        dict.set_item(3u32, info.max_capture_samples_required_for_enroll)?;
        Ok(dict.into())
    }

    #[pyo3(signature = (timeout=None, event=None, on_keepalive=None))]
    fn enroll_begin<'py>(
        &mut self,
        py: Python<'py>,
        timeout: Option<u32>,
        event: Option<Py<PyAny>>,
        on_keepalive: Option<Py<PyAny>>,
    ) -> PyResult<Py<PyAny>> {
        let cancel_fn = make_cancel_fn(&event);
        let mut keepalive_fn = make_keepalive_fn(&on_keepalive);
        let cancel_ref: Option<&dyn Fn() -> bool> = if event.is_some() {
            Some(&cancel_fn)
        } else {
            None
        };
        let keepalive_ref: Option<&mut dyn FnMut(u8)> = if on_keepalive.is_some() {
            Some(&mut keepalive_fn)
        } else {
            None
        };
        let result = self
            .get_mut()?
            .enroll_begin(timeout, keepalive_ref, cancel_ref)
            .map_err(ctap2_err)?;
        enroll_sample_result_to_py(py, &result)
    }

    #[pyo3(signature = (template_id, timeout=None, event=None, on_keepalive=None))]
    fn enroll_capture_next<'py>(
        &mut self,
        py: Python<'py>,
        template_id: &[u8],
        timeout: Option<u32>,
        event: Option<Py<PyAny>>,
        on_keepalive: Option<Py<PyAny>>,
    ) -> PyResult<Py<PyAny>> {
        let cancel_fn = make_cancel_fn(&event);
        let mut keepalive_fn = make_keepalive_fn(&on_keepalive);
        let cancel_ref: Option<&dyn Fn() -> bool> = if event.is_some() {
            Some(&cancel_fn)
        } else {
            None
        };
        let keepalive_ref: Option<&mut dyn FnMut(u8)> = if on_keepalive.is_some() {
            Some(&mut keepalive_fn)
        } else {
            None
        };
        let result = self
            .get_mut()?
            .enroll_capture_next(template_id, timeout, keepalive_ref, cancel_ref)
            .map_err(ctap2_err)?;
        enroll_sample_result_to_py(py, &result)
    }

    fn enroll_cancel(&mut self) -> PyResult<()> {
        self.get_mut()?.enroll_cancel().map_err(ctap2_err)
    }

    fn enumerate_enrollments<'py>(&mut self, py: Python<'py>) -> PyResult<Py<PyAny>> {
        let templates = self.get_mut()?.enumerate_enrollments().map_err(ctap2_err)?;
        fingerprint_templates_to_py(py, &templates)
    }

    fn set_name(&mut self, template_id: &[u8], name: &str) -> PyResult<()> {
        self.get_mut()?
            .set_name(template_id, name)
            .map_err(ctap2_err)
    }

    fn remove_enrollment(&mut self, template_id: &[u8]) -> PyResult<()> {
        self.get_mut()?
            .remove_enrollment(template_id)
            .map_err(ctap2_err)
    }
}

// ---------------------------------------------------------------------------
// SmartCard-backed LargeBlobs
// ---------------------------------------------------------------------------

#[pyclass(name = "LargeBlobsCcid", unsendable)]
pub struct PyLargeBlobsCcid {
    inner: Option<LargeBlobs<BoxedSmartCardConnection>>,
}

impl PyLargeBlobsCcid {
    fn get_mut(&mut self) -> PyResult<&mut LargeBlobs<BoxedSmartCardConnection>> {
        self.inner
            .as_mut()
            .ok_or_else(|| PyRuntimeError::new_err("LargeBlobs has been closed"))
    }
}

#[pymethods]
impl PyLargeBlobsCcid {
    #[new]
    fn new(
        session: &mut PyCtap2SessionCcid,
        protocol: &PyPinProtocol,
        pin_token: &[u8],
    ) -> PyResult<Self> {
        let ctap2 = session.take_session()?;
        let inner = match LargeBlobs::new(ctap2, protocol.protocol(), pin_token.to_vec()) {
            Ok(lb) => lb,
            Err((e, s)) => {
                session.restore_session(s);
                return Err(ctap2_err(e));
            }
        };
        Ok(Self { inner: Some(inner) })
    }

    fn close(&mut self, session: &mut PyCtap2SessionCcid) -> PyResult<()> {
        let lb = self
            .inner
            .take()
            .ok_or_else(|| PyRuntimeError::new_err("LargeBlobs has been closed"))?;
        session.restore_session(lb.into_session());
        Ok(())
    }

    fn read_blob_array<'py>(&mut self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        let data = self.get_mut()?.read_blob_array().map_err(ctap2_err)?;
        Ok(PyBytes::new(py, &data))
    }

    fn write_blob_array(&mut self, data: &[u8]) -> PyResult<()> {
        self.get_mut()?.write_blob_array(data).map_err(ctap2_err)
    }

    fn get_blob<'py>(
        &mut self,
        py: Python<'py>,
        large_blob_key: &[u8],
    ) -> PyResult<Option<Bound<'py, PyBytes>>> {
        match self
            .get_mut()?
            .get_blob(large_blob_key)
            .map_err(ctap2_err)?
        {
            Some(data) => Ok(Some(PyBytes::new(py, &data))),
            None => Ok(None),
        }
    }

    fn put_blob(&mut self, large_blob_key: &[u8], data: &[u8]) -> PyResult<()> {
        self.get_mut()?
            .put_blob(large_blob_key, data)
            .map_err(ctap2_err)
    }

    fn delete_blob(&mut self, large_blob_key: &[u8]) -> PyResult<()> {
        self.get_mut()?
            .delete_blob(large_blob_key)
            .map_err(ctap2_err)
    }
}

// ---------------------------------------------------------------------------
// FIDO HID-backed LargeBlobs
// ---------------------------------------------------------------------------

#[pyclass(name = "LargeBlobsFido", unsendable)]
pub struct PyLargeBlobsFido {
    inner: Option<LargeBlobs<BoxedFidoConnection>>,
}

impl PyLargeBlobsFido {
    fn get_mut(&mut self) -> PyResult<&mut LargeBlobs<BoxedFidoConnection>> {
        self.inner
            .as_mut()
            .ok_or_else(|| PyRuntimeError::new_err("LargeBlobsFido has been closed"))
    }
}

#[pymethods]
impl PyLargeBlobsFido {
    #[new]
    fn new(
        session: &mut PyCtap2SessionFido,
        protocol: &PyPinProtocol,
        pin_token: &[u8],
    ) -> PyResult<Self> {
        let ctap2 = session.take_session()?;
        let inner = match LargeBlobs::new(ctap2, protocol.protocol(), pin_token.to_vec()) {
            Ok(lb) => lb,
            Err((e, s)) => {
                session.restore_session(s);
                return Err(ctap2_err(e));
            }
        };
        Ok(Self { inner: Some(inner) })
    }

    fn close(&mut self, session: &mut PyCtap2SessionFido) -> PyResult<()> {
        let lb = self
            .inner
            .take()
            .ok_or_else(|| PyRuntimeError::new_err("LargeBlobsFido has been closed"))?;
        session.restore_session(lb.into_session());
        Ok(())
    }

    fn read_blob_array<'py>(&mut self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        let data = self.get_mut()?.read_blob_array().map_err(ctap2_err)?;
        Ok(PyBytes::new(py, &data))
    }

    fn write_blob_array(&mut self, data: &[u8]) -> PyResult<()> {
        self.get_mut()?.write_blob_array(data).map_err(ctap2_err)
    }

    fn get_blob<'py>(
        &mut self,
        py: Python<'py>,
        large_blob_key: &[u8],
    ) -> PyResult<Option<Bound<'py, PyBytes>>> {
        match self
            .get_mut()?
            .get_blob(large_blob_key)
            .map_err(ctap2_err)?
        {
            Some(data) => Ok(Some(PyBytes::new(py, &data))),
            None => Ok(None),
        }
    }

    fn put_blob(&mut self, large_blob_key: &[u8], data: &[u8]) -> PyResult<()> {
        self.get_mut()?
            .put_blob(large_blob_key, data)
            .map_err(ctap2_err)
    }

    fn delete_blob(&mut self, large_blob_key: &[u8]) -> PyResult<()> {
        self.get_mut()?
            .delete_blob(large_blob_key)
            .map_err(ctap2_err)
    }
}
