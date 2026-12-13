use crate::ast::go_lang::GoAdapter;
use crate::ast::java_lang::JavaAdapter;
use crate::ast::python::PythonAdapter;
use crate::ast::rust_lang::RustAdapter;
use crate::ast::ts::TsAdapter;
use crate::ast::LangAdapter;

static PYTHON_ADAPTER: PythonAdapter = PythonAdapter;
static TS_ADAPTER: TsAdapter = TsAdapter;
static RUST_ADAPTER: RustAdapter = RustAdapter;
static GO_ADAPTER: GoAdapter = GoAdapter;
static JAVA_ADAPTER: JavaAdapter = JavaAdapter;

pub struct LangRegistry {
    filter_name: &'static str,
    adapters: &'static [&'static dyn LangAdapter],
}

static ALL_ADAPTERS: &[&dyn LangAdapter] = &[
    &PYTHON_ADAPTER,
    &TS_ADAPTER,
    &RUST_ADAPTER,
    &GO_ADAPTER,
    &JAVA_ADAPTER,
];
static PYTHON_ONLY: &[&dyn LangAdapter] = &[&PYTHON_ADAPTER];
static TS_ONLY: &[&dyn LangAdapter] = &[&TS_ADAPTER];
static RUST_ONLY: &[&dyn LangAdapter] = &[&RUST_ADAPTER];
static GO_ONLY: &[&dyn LangAdapter] = &[&GO_ADAPTER];
static JAVA_ONLY: &[&dyn LangAdapter] = &[&JAVA_ADAPTER];

impl LangRegistry {
    /// Returns the built-in registry containing all supported language adapters (Python, TypeScript/JS, Rust, Go, Java).
    pub fn default_registry() -> Self {
        Self {
            filter_name: "auto",
            adapters: ALL_ADAPTERS,
        }
    }

    /// Returns a registry by language name (`"auto"`, `"all"`, `"python"`, `"py"`, `"ts"`, `"typescript"`, `"js"`, `"javascript"`, `"rust"`, `"rs"`, `"go"`, `"golang"`, `"java"`).
    pub fn by_name(lang_name: Option<&str>) -> Option<Self> {
        match lang_name {
            None | Some("auto") | Some("all") => Some(Self::default_registry()),
            Some("python") | Some("py") => Some(Self {
                filter_name: "python",
                adapters: PYTHON_ONLY,
            }),
            Some("ts") | Some("typescript") | Some("js") | Some("javascript") => Some(Self {
                filter_name: "ts",
                adapters: TS_ONLY,
            }),
            Some("rust") | Some("rs") => Some(Self {
                filter_name: "rust",
                adapters: RUST_ONLY,
            }),
            Some("go") | Some("golang") => Some(Self {
                filter_name: "go",
                adapters: GO_ONLY,
            }),
            Some("java") => Some(Self {
                filter_name: "java",
                adapters: JAVA_ONLY,
            }),
            _ => None,
        }
    }

    pub fn filter_name(&self) -> &'static str {
        self.filter_name
    }

    /// Finds the first adapter matching the given file path.
    pub fn adapter_for_path(&self, path: &str) -> Option<&'static dyn LangAdapter> {
        self.adapters
            .iter()
            .copied()
            .find(|adapter| adapter.matches_path(path))
    }

    /// Returns `true` if any registered adapter classifies `path` as a test file.
    pub fn is_test_file(&self, path: &str) -> bool {
        if let Some(adapter) = self.adapter_for_path(path) {
            return adapter.is_test_file(path);
        }
        self.adapters.iter().any(|adapter| adapter.is_test_file(path))
    }
}

pub fn python_adapter() -> &'static dyn LangAdapter {
    &PYTHON_ADAPTER
}

pub fn ts_adapter() -> &'static dyn LangAdapter {
    &TS_ADAPTER
}

pub fn rust_adapter() -> &'static dyn LangAdapter {
    &RUST_ADAPTER
}

pub fn go_adapter() -> &'static dyn LangAdapter {
    &GO_ADAPTER
}

pub fn java_adapter() -> &'static dyn LangAdapter {
    &JAVA_ADAPTER
}
