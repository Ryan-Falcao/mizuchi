pub mod go_lang;
pub mod java_lang;
pub mod python;
pub mod registry;
pub mod rust_lang;
pub mod ts;

use std::ops::{BitAnd, BitOr, BitOrAssign};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SideEffects(u32);

impl SideEffects {
    pub const NONE: Self = Self(0);
    pub const NETWORK: Self = Self(1 << 0);
    pub const DATABASE: Self = Self(1 << 1);
    pub const SHELL_EXEC: Self = Self(1 << 2);
    pub const FILESYSTEM: Self = Self(1 << 3);
    pub const ENV_ACCESS: Self = Self(1 << 4);

    #[inline]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    #[inline]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) != 0
    }

    #[inline]
    pub const fn difference(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    pub fn format_list(self) -> String {
        let mut parts = Vec::with_capacity(5);
        if self.contains(Self::SHELL_EXEC) {
            parts.push("SHELL/EXEC");
        }
        if self.contains(Self::DATABASE) {
            parts.push("DATABASE");
        }
        if self.contains(Self::NETWORK) {
            parts.push("NETWORK");
        }
        if self.contains(Self::FILESYSTEM) {
            parts.push("FILESYSTEM");
        }
        if self.contains(Self::ENV_ACCESS) {
            parts.push("ENV");
        }
        if parts.is_empty() {
            "NONE".to_string()
        } else {
            parts.join(", ")
        }
    }
}

impl BitOr for SideEffects {
    type Output = Self;

    #[inline]
    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for SideEffects {
    #[inline]
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitAnd for SideEffects {
    type Output = Self;

    #[inline]
    fn bitand(self, rhs: Self) -> Self::Output {
        Self(self.0 & rhs.0)
    }
}

#[derive(Debug, Clone, Default)]
pub struct SymbolInfo {
    /// e.g. `"charge"` or `"BillingService.charge"`
    pub name: String,
    /// e.g. `"charge"`
    pub short_name: String,
    /// Normalized signature, e.g. `"(user_id:int,amount:float)"`
    pub params_sig: String,
    /// Normalized return annotation or `""`
    pub return_type: String,
    /// 1-based line number
    pub line: u32,
    pub is_async: bool,
    pub is_public: bool,
    pub is_method: bool,
    pub side_effects: SideEffects,
    pub body_hash: u64,
}

#[derive(Debug, Clone, Default)]
pub struct RouteInfo {
    /// e.g. `"GET"`, `"POST"`, `"ROUTE"`
    pub method: String,
    /// e.g. `"/api/admin/users"`
    pub path: String,
    pub handler_name: String,
    pub line: u32,
    pub has_auth_guard: bool,
    pub auth_summary: String,
}

#[derive(Debug, Clone, Default)]
pub struct ImportInfo {
    /// e.g. `"app.services.billing"` or `".billing"`
    pub module_name: String,
    /// Optional specific symbol name, or `""`
    pub imported_sym: String,
    pub line: u32,
}

#[derive(Debug, Clone, Default)]
pub struct FileAnalysis {
    pub path: String,
    /// e.g. `"app.services.billing"` or `"src/services/billing"`
    pub module_name: String,
    pub semantic_hash: u64,
    pub symbols: Vec<SymbolInfo>,
    pub routes: Vec<RouteInfo>,
    pub imports: Vec<ImportInfo>,
    /// Unique function/method/component names referenced in this file
    pub call_names: Vec<String>,
}

pub trait LangAdapter: Sync {
    fn name(&self) -> &'static str;
    fn file_ext(&self) -> &'static str;
    fn matches_path(&self, path: &str) -> bool;
    fn is_test_file(&self, path: &str) -> bool;
    fn analyze_file(&self, path: &str, source: &str) -> Option<FileAnalysis>;
    fn ast_semantic_hash(&self, source: &str) -> u64;
    fn import_matches_module(
        &self,
        importer_path: &str,
        importer_mod: &str,
        imp: &ImportInfo,
        candidate_path: &str,
        candidate_mod: &str,
    ) -> bool;
}
