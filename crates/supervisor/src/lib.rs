// Excepción a `forbid(unsafe_code)`: este crate gestiona procesos y el sandbox
// (fork/exec, señales, límites de recursos), lo que puede requerir llamadas a
// libc sin envoltorio seguro. `deny` en vez de `forbid` obliga a habilitar cada
// uso con `#[allow(unsafe_code)]` local, y `clippy::undocumented_unsafe_blocks`
// exige el comentario `SAFETY:` correspondiente.
#![deny(unsafe_code)]
//! Sandbox de las corridas (E3-S1, ADR-0019): un contenedor Docker por corrida, con límites
//! de CPU, memoria y pids, sin red libre y como usuario no root. Implementa el
//! [`ak_drivers::Launcher`] que usa el arnés, y da al worker lo necesario para reconciliar
//! contenedores huérfanos. RTK en el sandbox (E3-S3): hook de Bash y `rtk gain` ([`rtk`]).
//! Guarda de lecturas grandes (E3-S6): hook de `Read` ([`read_guard`]). PEP (E6-S5): [`pep`].

mod docker;
pub mod pep;
pub mod read_guard;
pub mod rtk;

pub use docker::{
    CLIENT_ENV, CONTAINER_INPUT, CONTAINER_WORKDIR, CliNonDumpableIssue, CliNonDumpableStatus,
    DockerClient, DockerError, DockerLauncher, DockerSettings, OwnedContainer, Removal,
    SECCOMP_PROFILE, container_name, tool_container_name, verifier_container_name,
};
