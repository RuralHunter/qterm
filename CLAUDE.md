# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

QTerm is a Qt-based BBS (Bulletin Board System) client (telnet/SSH terminal emulator with BBS-aware features). C++ in namespace `QTerm`, plus a small C file for OpenSSL compat. Supports Qt 5 and Qt 6.

## Build

CMake 3.11+, out-of-source build. CI (`.github/workflows/main.yml`) builds with:

```sh
cmake -B build
cmake --build build --config Release
```

For a local dev build, run the binary from the build tree:

```sh
./build/src/qterm
```

The build copies runtime data (`qterm.cfg`, `address.xml`, `scheme/`, `scripts/`, `keyboard_profiles/`, translations, Qt help) into `build/src/`. `Global::iniWorkingDir()` (`src/qtermglobal.cpp`) detects the build tree by looking for `qterm.cfg` next to the executable and then uses `build/src/` as both the resource and config directory. Otherwise it uses `~/.qterm/` for config (which must already contain a `scheme/` directory) and an install prefix such as `/usr/share/qterm/` for resources.

### Optional features (CMake options in `src/CMakeLists.txt`)

All default ON except tests/debugger; each only activates if its dependency is found:

- `QTERM_ENABLE_SSH` — OpenSSL; compiles `src/ssh/*` and defines `SSH_ENABLED`
- `QTERM_ENABLE_DBUS` — `DBUS_ENABLED`, optional KWallet (`KWALLET_ENABLED`)
- `QTERM_ENABLE_SCRIPT` — **Qt5 Script only** (`SCRIPT_ENABLED`). Qt 6 has no QtScript, so scripting is silently disabled on Qt 6 builds. `QTERM_ENABLE_SCRIPT_DEBUGGER` (`SCRIPTTOOLS_ENABLED`) also requires Qt5 ScriptTools.
- `QTERM_ENABLE_QMEDIAPLAYER` (`QMEDIAPLAYER_ENABLED`), `QTERM_ENABLE_PHONON` (`PHONON_ENABLED`)
- `QTERM_ENABLE_TEST` (default OFF)

Qt 6 requires `Core5Compat` and `Tools`; Qt5/Qt6 differences are handled with `QT_VERSION_MAJOR` in `src/CMakeLists.txt`.

## Tests

Tests live in `src/test/` (QTest executables: `config`, `global`, `hostinfo`; `ssh` is commented out in `src/test/CMakeLists.txt`; `src/test/http` is a standalone qmake `.pro` project not in CMake). They are built only with `-DQTERM_ENABLE_TEST=ON` and are not run in CI.

Caveat: the test CMake files are legacy — they use `qt4_automoc`, `QT_*_LIBRARY` variables, and an undefined `EXEC_DIR` in `add_test(...)` — so expect to fix them before they configure/build/register correctly on Qt5/Qt6. Once built, individual QTest binaries can be run directly (e.g. `./build/src/test/config/testconfig`) or via `ctest`.

## Architecture

Signal/slot Qt widgets app. Entry point `src/main.cpp` registers the `UAOCodec` codec, then creates `QTerm::Frame`.

### Session management

- **`Frame`** (`src/qtermframe.{h,cpp}`, singleton `Frame::instance()`): main window. Hosts sessions as `QMdiSubWindow`s in a tabbed `QMdiArea` (`ui/mainframe.ui`), plus menus/toolbars/tray, address book and quick login dialogs, shortcuts, themes, and `Param` handling. Creates each session with `newWindow(param, uuid)`.
- **`Window`** (`src/qtermwindow.{h,cpp}`, derived from `WindowBase` → `QMdiSubWindow`): one session/terminal tab. Owns the whole per-session pipeline and connects its pieces in the constructor:
  - `Telnet` (`src/qtermtelnet.{h,cpp}`): telnet protocol option negotiation (NVT) and data framing. Owns a `Socket` (`src/qtermsocket.{h,cpp}`): `TelnetSocket` or `SSHSocket` depending on `HostInfo` type, with proxy/SOCKS5 handled in `SocketPrivate`.
  - `Decode` (`src/qtermdecode.{h,cpp}`): ANSI/VT escape-sequence state machine; decodes bytes via `QTextCodec` and mutates the `Buffer` (CR/LF, cursor, attributes, scroll regions, mouse-mode signal).
  - `Buffer` (`src/qtermbuffer.{h,cpp}`): the terminal screen model — rows of `TextLine` (`src/qtermtextline.{h,cpp}` / `TermString` in `src/termstring.{h,cpp}`) storing text, color, and attributes; selection, cursor, margins, modes.
  - `Screen` (includes `Input` and `Screen`) (`src/qtermscreen.{h,cpp}`): rendering widget (paints `Buffer` via `Canvas` scroll area in `src/qtermcanvas.{h,cpp}`), palettes (`src/pallete.{h,cpp}`), schemes (`src/scheme/*.scheme`), font metrics, selection, and keyboard/IME input; emits `inputEvent`.
  - `BBS` (`src/qtermbbs.{h,cpp}`): BBS-specific heuristics over the `Buffer` — page state (menu/list/read/edit), cursor position/type, URL and IP detection, message extraction, article selection. Script-facing via `ScriptHelper` when scripting is enabled.
  - `Zmodem` (`src/qtermzmodem.{h,cpp}`), `HostInfo` (`src/hostinfo.{h,cpp}`) with `TelnetInfo`/`SSHInfo`, `KeyboardTranslator` (`src/keyboardtranslator.{h,cpp}`, `.keytab` profiles in `src/keyboard_profiles/`), `Http` (`src/qtermhttp.{h,cpp}`), `IPLocation` (`src/qtermiplocation.{h,cpp}`), `Convert` (`src/qtermconvert.{h,cpp}`, simplified/traditional Chinese conversion).
  - Data flow: server → `Telnet` → `Decode` → `Buffer` → `Screen`/`BBS`; input: `Screen::Input`/`Window::keyPressEvent` → `KeyboardTranslator` → `Telnet::write`.
  - Scripting: `Window::initScript()` creates a `QScriptEngine` and `ScriptHelper` (`src/scripthelper.{h,cpp}`), which exposes the JS `QTerm` API documented in `doc/script.txt`; user/system scripts live in `src/scripts/` (control scripts are configured per address entry).

### SSH

`src/ssh/` is a self-contained SSH2 client implementation on top of OpenSSL (`transport`, `kex`, `key`, `auth`, `channel`, `packet`, `socket`, `crc32`, `libcrypto-compat.c`), exposed as `SSHSocket` (`src/ssh/socket.h`) and created by `Telnet` when the `HostInfo` is `SSHInfo`. Built only when OpenSSL is found.

### Configuration, state, resources

- **`Global`** (`src/qtermglobal.{h,cpp}`, singleton): paths, global preferences (`Pref`), language/codec/behavior settings, XML address book (`address.xml`) loading/saving and legacy `address.cfg` conversion.
- **`Config`** (`src/qtermconfig.{h,cpp}`): thin wrapper over `QSettings` INI (`qterm.cfg`) with version/upgrade handling; settings for shortcuts, toolbars, etc.
- **`Param`** (`src/qtermparam.{h,cpp}`): per-session options stored as a `QMap<QString, QString>`.
- UI `.ui` files in `src/ui/` (AUTOUIC, `Ui::Frame` etc.), Qt resources in `src/qterm.qrc` (icons in `src/pic/`), translations in `src/po/qterm_*.ts`, docs in `src/doc/` and `doc/`.

## Conventions and gotchas

- Most code is in `namespace QTerm`; files are prefixed `qterm*`. `src/qterm.h` includes generated `config.h` (defines `QTERM_VERSION`) when `HAVE_CONFIG_H` is set (it is set globally).
- Version lives in the top-level `CMakeLists.txt` (`QTERM_VERSION_*`); keep `RELEASE_NOTES` formatted with a blank-line-separated section matching the git tag for the release workflow.
- Guard optional-feature code with the matching `*_ENABLED` defines instead of adding unconditional dependencies.
- Keyboard profiles are Konsole-style `.keytab` files; themes are `.scheme` files. Both are copied into the build dir, so edits must preserve the filename conventions expected by `Global`/`KeyboardTranslator`.
