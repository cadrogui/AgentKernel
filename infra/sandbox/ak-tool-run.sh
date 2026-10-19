# E3-S4 (ADR-0057): corre una herramienta larga en su contenedor, después de la corrida que la
# pidió. Lo lanza el worker como `/bin/sh -c <este texto> ak-tool <comando> <dir> <max> <filtro>`
# (`ak_worker::tools`); no vive en la imagen. POSIX sh: dash en la imagen, el sh del host en modo
# host.
#
# - La salida (stdout + stderr) se recorta EN ORIGEN a <max> bytes (más uno, para saber si hubo
#   recorte) en <dir>/full.log; lo que sobra se descarta sin cortar el pipe (un `head` solo le
#   mandaría SIGPIPE al comando).
# - El resumen sale de RTK dentro del sandbox (invariante 8), acotado a 50 líneas: `rtk pipe -f
#   <filtro>` si la entrada de la tabla lo trae, si no `rtk test`; sin RTK, la cola del log. Si el
#   comando falló, `rtk test` guarda la salida completa para `rtk recall` en $RTK_RECALL_DB.
# - El código de salida es el del comando, guardado en una variable de este proceso (no en un
#   archivo que el comando pueda escribir) y devuelto como el de este proceso.
set -u
cmd=$1
dir=$2
max=$3
filter=$4
fifo=$(mktemp -u "${TMPDIR:-/tmp}/ak-tool.XXXXXX") || exit 125
mkfifo -m 600 "$fifo" || exit 125
{ head -c "$((max + 1))" > "$dir/full.log"; cat > /dev/null; } < "$fifo" &
reader=$!
sh -c "$cmd" < /dev/null > "$fifo" 2>&1
status=$?
wait "$reader"
rm -f "$fifo"
summarized=
if command -v rtk > /dev/null 2>&1; then
    # `rtk test` sobre el log ya recortado y con el código del comando: RTK guarda la salida
    # completa para `rtk recall` (solo si falló: `tee_on_success = false`) y deja la pista.
    # Un solo argumento: según la versión, `rtk test` no pasa los posicionales de `sh -c`. `max` y
    # `status` son números y `dir` lo elige el worker (sin comillas simples).
    rtk test sh -c "head -c $max '$dir/full.log'; exit $status" \
        > "$dir/rtk-test.txt" 2> /dev/null
    grep -o 'rtk recall [0-9a-f]*' "$dir/rtk-test.txt" | tail -n 1 > "$dir/recall_hint" || true
    if [ -n "$filter" ] \
        && head -c "$max" "$dir/full.log" | rtk pipe -f "$filter" > "$dir/rtk.txt" 2> /dev/null \
        && grep -q '[^[:space:]]' "$dir/rtk.txt"; then
        head -n 50 "$dir/rtk.txt" > "$dir/summary.txt"
        printf 'rtk:%s\n' "$filter" > "$dir/summary_source"
        summarized=1
    elif grep -q '[^[:space:]]' "$dir/rtk-test.txt"; then
        head -n 50 "$dir/rtk-test.txt" > "$dir/summary.txt"
        printf 'rtk:test\n' > "$dir/summary_source"
        summarized=1
    fi
    rm -f "$dir/rtk.txt" "$dir/rtk-test.txt"
fi
if [ -z "$summarized" ]; then
    head -c "$max" "$dir/full.log" | tail -n 50 > "$dir/summary.txt"
    printf 'tail\n' > "$dir/summary_source"
fi
exit "$status"
