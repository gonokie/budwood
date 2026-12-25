//! The names and icons of apps, as Android's home screen shows them.
//!
//! An app's name depends on the language, and its icon is drawn from its
//! resources. The launcher has done both, and keeps them in a database, which
//! is read here.

use std::ffi::{CStr, CString, c_char, c_int, c_uchar, c_void};
use std::path::Path;
use std::ptr::{null, null_mut};

use crate::apps::Launcher;

/// The launchers of Android's images.
const LAUNCHERS: [&str; 2] = [
    "com.android.launcher3",
    "com.google.android.apps.nexuslauncher",
];
/// The first is what opens the app, and the second the app as a whole.
const QUERY: &CStr = c"SELECT label, icon FROM icons WHERE componentName IN (?1, ?2) \
    AND label <> '' ORDER BY componentName = ?1 DESC LIMIT 1";
/// The largest database there is any sense in.
const MOST: u64 = 256 << 20;

const OK: c_int = 0;
const ROW: c_int = 100;
/// `SQLITE_DESERIALIZE_READONLY`.
const READ_ONLY: u32 = 4;

#[link(name = "sqlite3")]
unsafe extern "C" {
    fn sqlite3_open(name: *const c_char, db: *mut *mut c_void) -> c_int;
    fn sqlite3_close(db: *mut c_void) -> c_int;
    fn sqlite3_deserialize(
        db: *mut c_void,
        schema: *const c_char,
        data: *mut c_uchar,
        len: i64,
        room: i64,
        flags: u32,
    ) -> c_int;
    fn sqlite3_prepare_v2(
        db: *mut c_void,
        sql: *const c_char,
        len: c_int,
        statement: *mut *mut c_void,
        rest: *mut *const c_char,
    ) -> c_int;
    fn sqlite3_bind_text(
        statement: *mut c_void,
        at: c_int,
        text: *const c_char,
        len: c_int,
        done: *const c_void,
    ) -> c_int;
    fn sqlite3_step(statement: *mut c_void) -> c_int;
    fn sqlite3_column_blob(statement: *mut c_void, at: c_int) -> *const c_void;
    fn sqlite3_column_bytes(statement: *mut c_void, at: c_int) -> c_int;
    fn sqlite3_finalize(statement: *mut c_void) -> c_int;
}

/// How an app is shown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Label {
    pub(crate) name: String,
    /// A PNG picture, or nothing.
    pub(crate) icon: Vec<u8>,
}

/// How `package`'s app is shown by the launcher under `root`, or `launcher` if
/// what opens the app is known. None if the launcher has not come to it.
pub(crate) fn find(root: &Path, package: &str, launcher: Option<&Launcher>) -> Option<Label> {
    let whole = format!("{package}/{package}.");
    let exact = launcher.map_or_else(
        || whole.clone(),
        |launcher| format!("{}/{}", launcher.package, launcher.class),
    );
    LAUNCHERS.iter().find_map(|launcher| {
        let path = root.join(format!("data/data/{launcher}/databases/app_icons.db"));
        let small = std::fs::metadata(&path).is_ok_and(|data| data.len() <= MOST);
        // A copy: the launcher may write to it. One read halfway through that
        // is an error at worst, and tried again.
        let data = small.then(|| std::fs::read(&path).ok()).flatten()?;
        look_up(data, &exact, &whole)
    })
}

/// A database in memory.
struct Database {
    db: *mut c_void,
    /// What it reads, until it is closed.
    data: Vec<u8>,
}

impl Drop for Database {
    fn drop(&mut self) {
        // SAFETY: opened, or null, which does nothing; nothing uses it now.
        unsafe { sqlite3_close(self.db) };
    }
}

/// A question to it.
struct Statement<'a> {
    statement: *mut c_void,
    _of: &'a Database,
}

impl Drop for Statement<'_> {
    fn drop(&mut self) {
        // SAFETY: made, or null, which does nothing; nothing uses it now.
        unsafe { sqlite3_finalize(self.statement) };
    }
}

impl Statement<'_> {
    /// What the row there is has in column `at`.
    fn column(&self, at: c_int) -> Vec<u8> {
        // SAFETY: there is a row, with that column.
        let from = unsafe { sqlite3_column_blob(self.statement, at) };
        // SAFETY: as above.
        let len = unsafe { sqlite3_column_bytes(self.statement, at) };
        match usize::try_from(len) {
            Ok(len) if len > 0 && !from.is_null() => {
                // SAFETY: SQLite says so many bytes are there, until the next
                // step.
                unsafe { std::slice::from_raw_parts(from.cast::<u8>(), len) }.to_vec()
            }
            _ => Vec::new(),
        }
    }
}

fn look_up(mut data: Vec<u8>, exact: &str, whole: &str) -> Option<Label> {
    // Bytes 18 and 19 are 2 if changes go in another file first: one that is
    // only read, and has none, is as if they did not.
    data.get_mut(18..20)?.fill(1);
    let mut database = Database {
        db: null_mut(),
        data,
    };
    // SAFETY: the name ends with a NUL, and `db` takes the database.
    let opened = unsafe { sqlite3_open(c":memory:".as_ptr(), &raw mut database.db) };
    let len = i64::try_from(database.data.len()).ok()?;
    let from = database.data.as_mut_ptr();
    // SAFETY: `data` stays as long as `db`, which does not write to it.
    let read = opened == OK
        && unsafe { sqlite3_deserialize(database.db, null(), from, len, len, READ_ONLY) } == OK;
    if !read {
        return None;
    }
    let mut statement = Statement {
        statement: null_mut(),
        _of: &database,
    };
    let into = &raw mut statement.statement;
    // SAFETY: the query ends with a NUL, and `into` takes the statement.
    if unsafe { sqlite3_prepare_v2(database.db, QUERY.as_ptr(), -1, into, null_mut()) } != OK {
        return None;
    }
    let names = [CString::new(exact).ok()?, CString::new(whole).ok()?];
    for (at, name) in (1..).zip(&names) {
        // SAFETY: `name` ends with a NUL, and stays until the statement was
        // used, so nothing is to be done with it after.
        unsafe { sqlite3_bind_text(statement.statement, at, name.as_ptr(), -1, null()) };
    }
    // SAFETY: made above.
    if unsafe { sqlite3_step(statement.statement) } != ROW {
        return None;
    }
    Some(Label {
        name: String::from_utf8(statement.column(0)).ok()?,
        icon: statement.column(1),
    })
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use super::*;

    #[test]
    fn an_app_is_shown_as_the_launcher_does() {
        let root = std::env::temp_dir().join(format!("budwood-labels-{}", std::process::id()));
        let directory = root.join("data/data/com.android.launcher3/databases");
        std::fs::create_dir_all(&directory).unwrap();
        let launcher = Launcher {
            package: "a.b".into(),
            class: "a.b.Main".into(),
        };
        assert_eq!(find(&root, "a.b", Some(&launcher)), None, "no database");
        let made = Command::new("/usr/bin/sqlite3")
            .arg(directory.join("app_icons.db"))
            .arg(
                "CREATE TABLE icons (componentName TEXT, label TEXT, icon BLOB);
                INSERT INTO icons VALUES
                ('a.b/a.b.', 'Whole', NULL), ('a.b/a.b.Main', 'Main', x'0102'),
                ('a.b/a.b.Widget', 'Widget', NULL), ('c/c.Widget', 'Other', NULL);",
            )
            .status();
        assert!(made.unwrap().success());
        let label = |name: &str, icon: &[u8]| {
            let (name, icon) = (name.to_owned(), icon.to_vec());
            Some(Label { name, icon })
        };
        assert_eq!(find(&root, "a.b", Some(&launcher)), label("Main", &[1, 2]));
        assert_eq!(find(&root, "a.b", None), label("Whole", &[]));
        let other = Launcher {
            class: "a.b.Other".into(),
            ..launcher
        };
        assert_eq!(find(&root, "a.b", Some(&other)), label("Whole", &[]));
        assert_eq!(find(&root, "c", None), None, "a widget only");
        // Not a database.
        std::fs::write(directory.join("app_icons.db"), [7; 4096]).unwrap();
        assert_eq!(find(&root, "a.b", None), None);
        std::fs::write(directory.join("app_icons.db"), []).unwrap();
        assert_eq!(find(&root, "a.b", None), None);
        std::fs::remove_dir_all(&root).unwrap();
    }
}
