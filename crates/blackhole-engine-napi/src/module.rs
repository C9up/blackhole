//! Blackhole's shield as a Ream module: refused requests are answered by Ream's
//! native server, before JavaScript.
//!
//! The types below are the C interface of Ream's server, written out from its
//! `crates/ream-http/src/module.rs` at [`VERSION`]: the layouts must match, and
//! Ream refuses to start on another version. Requests the shield lets through
//! still go through the whole middleware.

use blackhole_engine::shield::Shield;
use std::collections::BTreeMap;
use std::ffi::c_void;
use std::panic::{catch_unwind, AssertUnwindSafe};

const VERSION: u32 = 1;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Str {
    ptr: *const u8,
    len: usize,
}

impl Str {
    fn lend(text: &str) -> Self {
        Self {
            ptr: text.as_ptr(),
            len: text.len(),
        }
    }

    /// # Safety
    /// `ptr` is null, or points to `len` bytes that outlive `'a`.
    unsafe fn read<'a>(self) -> &'a str {
        if self.ptr.is_null() {
            return "";
        }
        // SAFETY: the caller's contract. Ream lends `String`s: always UTF-8.
        std::str::from_utf8(unsafe { std::slice::from_raw_parts(self.ptr, self.len) })
            .unwrap_or_default()
    }
}

#[repr(C)]
pub struct Call {
    method: Str,
    path: Str,
    query: Str,
    ip: Str,
    request: *const c_void,
    header: unsafe extern "C" fn(*const c_void, Str) -> Str,
    reply: *mut c_void,
    set_status: unsafe extern "C" fn(*mut c_void, u16),
    set_header: unsafe extern "C" fn(*mut c_void, Str, Str),
    set_body: unsafe extern "C" fn(*mut c_void, Str),
}

type Fail = unsafe extern "C" fn(*mut c_void, Str);

#[repr(C)]
pub struct Table {
    version: u32,
    load: unsafe extern "C" fn(Str, Fail, *mut c_void) -> *mut c_void,
    unload: unsafe extern "C" fn(*mut c_void),
    on_request: unsafe extern "C" fn(*mut c_void, *const Call) -> u32,
}

const PASS: u32 = 0;
const ANSWERED: u32 = 1;
const FAILED: u32 = 2;

static TABLE: Table = Table {
    version: VERSION,
    load,
    unload,
    on_request,
};

/// The entry point Ream looks up.
#[no_mangle]
pub extern "C" fn ream_module() -> *const Table {
    &TABLE
}

/// What `BlackholeServerMiddleware.native` writes.
struct Config {
    shield: Shield,
    /// The protective headers of a refusal, `content-type` included.
    headers: BTreeMap<String, String>,
}

fn parse(config: &str) -> Option<Config> {
    let value: serde_json::Value = serde_json::from_str(config).ok()?;
    Some(Config {
        shield: Shield {
            path_traversal: value.get("pathTraversal")?.as_bool()?,
            param_pollution: value.get("paramPollution")?.as_bool()?,
        },
        headers: value
            .get("headers")?
            .as_object()?
            .iter()
            .map(|(name, value)| Some((name.clone(), value.as_str()?.to_string())))
            .collect::<Option<_>>()?,
    })
}

unsafe extern "C" fn load(config: Str, fail: Fail, sink: *mut c_void) -> *mut c_void {
    // SAFETY: Ream lends `config` for the call.
    let config = unsafe { config.read() };
    match catch_unwind(|| parse(config)) {
        Ok(Some(config)) => Box::into_raw(Box::new(config)).cast(),
        _ => {
            // SAFETY: `sink` is the one that goes with `fail`.
            unsafe { fail(sink, Str::lend("blackhole cannot read its configuration")) };
            std::ptr::null_mut()
        }
    }
}

unsafe extern "C" fn unload(state: *mut c_void) {
    // SAFETY: the box `load` leaked, handed back once.
    drop(unsafe { Box::from_raw(state.cast::<Config>()) });
}

unsafe extern "C" fn on_request(state: *mut c_void, call: *const Call) -> u32 {
    // SAFETY: `state` is `load`'s, never written to since; `call` and what it
    // lends are valid until this returns.
    let (config, call) = unsafe { (&*state.cast::<Config>(), &*call) };
    catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: as above.
        unsafe { answer(config, call) }
    }))
    .unwrap_or(FAILED)
}

/// # Safety
/// `call` is one Ream is waiting on.
unsafe fn answer(config: &Config, call: &Call) -> u32 {
    // SAFETY: the caller's contract, for every call below.
    unsafe {
        // A preflight is answered by CORS, which comes before the shield.
        if call.method.read() == "OPTIONS" {
            return PASS;
        }
        let Some(refusal) = config.shield.check(call.path.read(), call.query.read()) else {
            return PASS;
        };
        (call.set_status)(call.reply, refusal.status);
        for (name, value) in &config.headers {
            (call.set_header)(call.reply, Str::lend(name), Str::lend(value));
        }
        (call.set_body)(call.reply, Str::lend(&refusal.body));
        ANSWERED
    }
}
