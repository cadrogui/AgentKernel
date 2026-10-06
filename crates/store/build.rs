// `sqlx::migrate!` embebe `migrations/` al compilar; sin esto, agregar una migración nueva sin
// tocar el crate deja el MIGRATOR viejo y los tests corren sin ella.
fn main() {
    println!("cargo:rerun-if-changed=../../migrations");
}
