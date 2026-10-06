// Excepción a `forbid(unsafe_code)`: este crate gestiona procesos y el sandbox
// (fork/exec, señales, límites de recursos), lo que puede requerir llamadas a
// libc sin envoltorio seguro. `deny` en vez de `forbid` obliga a habilitar cada
// uso con `#[allow(unsafe_code)]` local, y `clippy::undocumented_unsafe_blocks`
// exige el comentario `SAFETY:` correspondiente.
#![deny(unsafe_code)]
