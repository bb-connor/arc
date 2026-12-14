use chio_kernel::Guard;

use crate::abi::WasmGuardAbi;
use crate::config::WasmGuardConfig;
use crate::error::WasmGuardError;
use crate::manifest::{self, TrustedGuardModuleKeys};

use super::guard::WasmGuard;

/// Runtime that manages a collection of loaded WASM guard modules.
///
/// Guards are sorted by priority (lower = earlier) before evaluation.
pub struct WasmGuardRuntime {
    guards: Vec<WasmGuard>,
}

impl WasmGuardRuntime {
    /// Create a new empty runtime.
    pub fn new() -> Self {
        Self { guards: Vec::new() }
    }

    /// Register a pre-loaded WASM guard.
    pub fn add_guard(&mut self, guard: WasmGuard) {
        self.guards.push(guard);
    }

    /// Load a WASM guard from a configuration entry and a backend factory.
    ///
    /// Reads the module under the configured size bound, then admits it
    /// under its adjacent manifest and `.wasm.sig` sidecar against the
    /// host's `trusted` guard module keys. The configured name must equal
    /// the verified module name. The `factory` closure receives only the
    /// verified bytes and the fuel limit; it never runs for unverified bytes.
    pub fn load_guard<F>(
        &mut self,
        config: &WasmGuardConfig,
        trusted: &TrustedGuardModuleKeys,
        factory: F,
    ) -> Result<(), WasmGuardError>
    where
        F: FnOnce(&[u8], u64) -> Result<Box<dyn WasmGuardAbi>, WasmGuardError>,
    {
        let wasm_bytes =
            crate::input::read_file(std::path::Path::new(&config.path), config.max_module_size)
                .map_err(|source| WasmGuardError::InputFile {
                    path: config.path.clone().into(),
                    source,
                })?;
        let guard_manifest = manifest::load_manifest(&config.path)?;
        manifest::verify_abi_version(&guard_manifest.abi_version)?;
        manifest::verify_wasm_hash(&wasm_bytes, &guard_manifest.wasm_sha256)?;
        let module =
            manifest::verify_guard_signature(&config.path, wasm_bytes, &guard_manifest, trusted)?;
        if module.name() != config.name {
            return Err(WasmGuardError::SignatureVerification(format!(
                "configured guard name {:?} does not match verified module name {:?}",
                config.name,
                module.name()
            )));
        }

        let backend = factory(module.bytes(), config.fuel_limit)?;

        self.guards.push(WasmGuard::new(
            config.name.clone(),
            backend,
            config.advisory,
            Some(module.module_hash().to_string()),
        ));

        Ok(())
    }

    /// Return the number of loaded guards.
    #[must_use]
    pub fn guard_count(&self) -> usize {
        self.guards.len()
    }

    /// Return an iterator over the loaded guards as `&dyn Guard`.
    pub fn guards(&self) -> impl Iterator<Item = &WasmGuard> {
        self.guards.iter()
    }

    /// Convert this runtime into a vector of boxed `Guard` trait objects
    /// suitable for registering on the kernel.
    pub fn into_guards(self) -> Vec<Box<dyn Guard>> {
        self.guards
            .into_iter()
            .map(|g| Box::new(g) as Box<dyn Guard>)
            .collect()
    }
}

impl Default for WasmGuardRuntime {
    fn default() -> Self {
        Self::new()
    }
}
