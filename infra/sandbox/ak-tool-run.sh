# E3-S4 (ADR-0057): corre una herramienta larga en su contenedor, después de la corrida que la
# pidió. Lo lanza el worker como `/bin/sh -c <este texto> ak-tool <comando> <dir> <max> <filtro>`
# (`ak_worker::tools`); no vive en la imagen. POSIX sh: dash en la imagen, el sh del host en modo
# host.
#
# - La salida (stdout + stderr) se recorta EN ORIGEN a <max> bytes (más uno, para saber si hubo
#   recorte) en <dir>/full.log; lo que sobra se descarta sin cortar el pipe (un `head` solo le
#   mandaría SIGPIPE al comando).
# - El resumen sale de RTK dentro del sandbox (`rtk pipe -f <filtro>`, invariante 8) y se acota a
#   50 líneas; sin filtro, o si RTK falla, es la cola del log. RTK guarda la salida completa para
#   `rtk recall` en $RTK_RECALL_DB.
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
if [ -n "$filter" ] && command -v rtk > /dev/null 2>&1; then
    if head -c "$max" "$dir/full.log" | rtk pipe -f "$filter" > "$dir/rtk.txt" 2> /dev/null \
        && [ -s "$dir/rtk.txt" ]; then
        head -n 50 "$dir/rtk.txt" > "$dir/summary.txt"
        # La pista de recuperación va al final de la salida de RTK: se guarda aunque el
        # resumen la corte.
        grep -o 'rtk recall [0-9a-f]*' "$dir/rtk.txt" | tail -n 1 > "$dir/recall_hint" || true
        printf 'rtk:%s\n' "$filter" > "$dir/summary_source"
        summarized=1
    fi
    rm -f "$dir/rtk.txt"
fi
if [ -z "$summarized" ]; then
    head -c "$max" "$dir/full.log" | tail -n 50 > "$dir/summary.txt"
    printf 'tail\n' > "$dir/summary_source"
fi
exit "$status"
