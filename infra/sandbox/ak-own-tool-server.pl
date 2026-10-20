# Servidor de herramientas del loop propio (E11-S1, ADR-0069). Corre DENTRO del sandbox, uno por
# corrida: el arnés lo lanza con el `Launcher` como `perl -e <este archivo> -- <opciones>` (en
# Docker, bajo el relay como cualquier corrida: baja a `agent` y su stdout es un socket que las
# herramientas no pueden abrir). Embebido en `ak_drivers` con `include_str!`; no vive en la imagen.
#
# Protocolo: una línea JSON por pedido en stdin y una por respuesta en stdout, en orden.
#   pedido:    {"id":N,"op":"bash|read|write|edit|exit", ...}
#   respuesta: {"id":N,"ok":true|false,"output":"...","exit":N|null,"truncated":true|false}
#   aviso:     {"id":N,"pgid":P} por cada proceso que lanza (antes de la respuesta)
# La decisión de política (PEP) ya ocurrió en el host antes de cada pedido: este proceso solo
# ejecuta. La salida se recorta EN ORIGEN a --max-output bytes, sin cortar el pipe del comando.
#
# Opciones: --max-output <bytes> --timeout <segundos> --rtk-hook <ruta o vacío>.
# Con --rtk-hook (solo en Docker), `bash` pasa el comando por el hook de RTK de la CLI (las
# mismas guardas de HOME/XDG/RTK_/env -i y la reescritura a `rtk ...`, invariante 8): un hook
# que falla o deniega bloquea el comando. Sin la opción no hay RTK (modo host, como la CLI).
#
# Las herramientas de archivo resuelven la ruta con realpath: si un enlace simbólico la cambia,
# la operación se rechaza (la política se decidió sobre la ruta escrita, no sobre su destino).
use strict;
use warnings;
use JSON::PP ();
use POSIX ();
use Cwd ();
use File::Path ();
use File::Basename ();

my %opt = (max_output => 32768, timeout => 300, rtk_hook => "");
while (@ARGV) {
    my $k = shift @ARGV;
    my $v = shift @ARGV;
    last unless defined $v;
    $opt{max_output} = int($v) if $k eq "--max-output";
    $opt{timeout} = int($v) if $k eq "--timeout";
    $opt{rtk_hook} = $v if $k eq "--rtk-hook";
}
$opt{max_output} = 32768 if $opt{max_output} <= 0;
$opt{timeout} = 300 if $opt{timeout} <= 0;

my $json = JSON::PP->new->ascii->canonical;
# Los pedidos llegan como bytes UTF-8.
my $json_in = JSON::PP->new->utf8;
my $cwd = Cwd::getcwd();
my $current_id;
$| = 1;

sub text {
    my $bytes = shift // "";
    my $copy = $bytes;
    return $copy if utf8::decode($copy);
    $bytes =~ s/[^\x00-\x7f]/?/g;
    return $bytes;
}

sub reply {
    my ($id, $ok, $output, $exit, $truncated) = @_;
    print $json->encode({
        id => $id,
        ok => $ok ? JSON::PP::true : JSON::PP::false,
        output => text($output),
        exit => $exit,
        truncated => $truncated ? JSON::PP::true : JSON::PP::false,
    }), "\n";
}

# Corre argv con stdin = $input, stdout+stderr juntos en un pipe, en su propio grupo de procesos.
# Devuelve (código, salida acotada, recortada, vencida). Si el comando sale pero algo en segundo
# plano retiene el pipe, deja de leer tras una gracia corta (no espera el EOF).
sub run_capture {
    my ($argv, $input, $timeout, $max) = @_;
    pipe(my $out_r, my $out_w) or return (undef, "pipe: $!", 0, 0);
    pipe(my $in_r, my $in_w) or return (undef, "pipe: $!", 0, 0);
    my $pid = fork();
    return (undef, "fork: $!", 0, 0) unless defined $pid;
    if (!$pid) {
        POSIX::setpgid(0, 0);
        close $out_r;
        close $in_w;
        open(STDIN, "<&", $in_r) or POSIX::_exit(126);
        open(STDOUT, ">&", $out_w) or POSIX::_exit(126);
        open(STDERR, ">&", $out_w) or POSIX::_exit(126);
        exec { $argv->[0] } @$argv or POSIX::_exit(127);
    }
    close $out_w;
    close $in_r;
    # El arnés anota el grupo: en modo host lo mata al terminar la corrida aunque este proceso
    # ya no exista (lo que quede en segundo plano no sobrevive a la corrida).
    print $json->encode({ id => $current_id, pgid => $pid }), "\n";
    if (defined $input && length $input) {
        local $SIG{PIPE} = "IGNORE";
        my $buf = $input;
        while (length $buf) {
            my $n = syswrite($in_w, $buf);
            last unless defined $n && $n > 0;
            substr($buf, 0, $n) = "";
        }
    }
    close $in_w;
    my ($out, $truncated, $timed_out, $status, $exited_at) = ("", 0, 0, undef, undef);
    my $deadline = time + $timeout;
    my $rin = "";
    vec($rin, fileno($out_r), 1) = 1;
    while (1) {
        if (!defined $status) {
            my $w = waitpid($pid, POSIX::WNOHANG());
            if ($w == $pid) {
                $status = $?;
                $exited_at = time;
            }
        }
        if (time >= $deadline) {
            $timed_out = 1;
            kill "KILL", -$pid;
            last;
        }
        last if defined $exited_at && time - $exited_at >= 1;
        my $ready = select(my $rout = $rin, undef, undef, 0.1);
        next unless $ready && $ready > 0;
        my $n = sysread($out_r, my $buf, 65536);
        last unless $n;
        if (length($out) < $max) {
            my $room = $max - length($out);
            if (length($buf) > $room) {
                $out .= substr($buf, 0, $room);
                $truncated = 1;
            } else {
                $out .= $buf;
            }
        } else {
            $truncated = 1;
        }
    }
    close $out_r;
    # Lo que quede del grupo (procesos en segundo plano) no sigue escribiendo en esta llamada.
    kill "KILL", -$pid if $timed_out;
    if (!defined $status) {
        kill "KILL", -$pid;
        waitpid($pid, 0);
        $status = $?;
    }
    my $code = $status & 127 ? 128 + ($status & 127) : $status >> 8;
    return ($code, $out, $truncated, $timed_out);
}

sub shell {
    for my $sh ("/bin/bash", "/usr/bin/bash", "/bin/sh") {
        return $sh if -x $sh;
    }
    return "/bin/sh";
}

sub rtk_command {
    my $cmd = shift;
    return ($cmd, undef) if $opt{rtk_hook} eq "";
    my $event = $json->encode({
        session_id => "own-loop",
        hook_event_name => "PreToolUse",
        tool_name => "Bash",
        tool_input => { command => $cmd },
        cwd => $cwd,
    });
    my ($code, $out) = run_capture(["/bin/sh", $opt{rtk_hook}], $event, 30, 1 << 20);
    return (undef, "AgentKernel: el hook de RTK falló; el comando se rechaza (invariante 8).")
        if !defined $code || $code != 0;
    return ($cmd, undef) if $out !~ /\S/;
    my $decision = eval { $json->decode(text($out)) };
    return (undef, "AgentKernel: respuesta ilegible del hook de RTK; el comando se rechaza.")
        unless ref $decision eq "HASH";
    my $hso = $decision->{hookSpecificOutput} // {};
    if (($hso->{permissionDecision} // "") eq "deny") {
        return (undef, $hso->{permissionDecisionReason} // "AgentKernel: comando denegado por el hook de RTK.");
    }
    my $rewritten = $hso->{updatedInput}{command};
    return (defined $rewritten && $rewritten ne "" ? $rewritten : $cmd, undef);
}

sub op_bash {
    my $req = shift;
    my $cmd = $req->{command};
    return (0, "falta command", undef, 0) unless defined $cmd && !ref $cmd && $cmd ne "";
    my ($run, $denied) = rtk_command($cmd);
    return (0, $denied, undef, 0) if defined $denied;
    utf8::encode($run);
    my $timeout = $req->{timeout_secs} // $opt{timeout};
    $timeout = $opt{timeout} if $timeout !~ /^\d+$/ || $timeout <= 0 || $timeout > $opt{timeout};
    my ($code, $out, $truncated, $timed_out) =
        run_capture([shell(), "-c", $run], "", $timeout, $opt{max_output});
    return (0, $out, undef, 0) unless defined $code;
    $out .= "\n[AgentKernel: el comando superó ${timeout} s y se mató]" if $timed_out;
    return (1, $out, $code, $truncated);
}

# Ruta absoluta lexica (contra el cwd) y su realpath (o el del directorio padre + el nombre).
sub checked_path {
    my $path = shift;
    return (undef, "falta la ruta") unless defined $path && !ref $path && $path ne "";
    utf8::encode($path);
    $path = "$cwd/$path" unless $path =~ m{^/};
    my @parts;
    for my $p (split m{/+}, $path) {
        next if $p eq "" || $p eq ".";
        if ($p eq "..") { pop @parts; next; }
        push @parts, $p;
    }
    my $lexical = "/" . join("/", @parts);
    my $real;
    if (-e $lexical || -l $lexical) {
        $real = Cwd::realpath($lexical);
    } else {
        my $dir = File::Basename::dirname($lexical);
        my $name = File::Basename::basename($lexical);
        my $parent = -d $dir ? Cwd::realpath($dir) : undef;
        if (!defined $parent) {
            # El directorio no existe todavía: lo que sí existe más arriba no puede ser un enlace.
            my $up = $dir;
            $up = File::Basename::dirname($up) while !-e $up && $up ne "/";
            my $up_real = Cwd::realpath($up) // "";
            return (undef, "ruta inválida: $lexical") if $up_real ne $up;
            return ($lexical, undef);
        }
        $real = $parent eq "/" ? "/$name" : "$parent/$name";
    }
    return (undef, "ruta inválida: $lexical") unless defined $real;
    return (undef, "AgentKernel: $lexical pasa por un enlace simbólico (apunta a $real); usá la ruta real")
        if $real ne $lexical;
    return ($lexical, undef);
}

sub slurp {
    my $path = shift;
    open(my $fh, "<:raw", $path) or return (undef, "no se pudo leer $path: $!");
    local $/;
    my $data = <$fh>;
    close $fh;
    return ($data // "", undef);
}

sub spit {
    my ($path, $data) = @_;
    my $dir = File::Basename::dirname($path);
    eval { File::Path::make_path($dir) unless -d $dir; 1 } or return "no se pudo crear $dir";
    open(my $fh, ">:raw", $path) or return "no se pudo escribir $path: $!";
    print $fh $data;
    close $fh or return "no se pudo escribir $path: $!";
    return undef;
}

# Solo archivos regulares: un FIFO o un dispositivo (`/dev/zero`) colgaría o llenaría la memoria.
sub regular_file {
    my $path = shift;
    return "$path es un directorio" if -d $path;
    return "$path no es un archivo regular" if -e $path && !-f $path;
    return undef;
}

# Edit lee el archivo entero: con tope.
my $max_edit_bytes = 16 << 20;

sub op_read {
    my $req = shift;
    my ($path, $err) = checked_path($req->{file_path});
    return (0, $err, undef, 0) if defined $err;
    my $kind = regular_file($path);
    return (0, $kind, undef, 0) if defined $kind;
    open(my $fh, "<:raw", $path) or return (0, "no se pudo leer $path: $!", undef, 0);
    my $offset = $req->{offset} // 1;
    $offset = 1 if $offset !~ /^\d+$/ || $offset < 1;
    my $limit = $req->{limit} // 2000;
    $limit = 2000 if $limit !~ /^\d+$/ || $limit < 1;
    # Lectura por bloques: una línea más larga que el tope se corta, nunca se acumula entera.
    my ($out, $n, $truncated) = ("", 0, 0);
    my $max = $opt{max_output};
    my $emit = sub {
        my $text = shift;
        $n++;
        return 1 if $n < $offset;
        if ($n >= $offset + $limit) { $truncated = 1; return 0; }
        $text =~ s/\r\z//;
        my $entry = sprintf("%6d\t%s\n", $n, $text);
        if (length($out) + length($entry) > $max) {
            $out .= substr($entry, 0, $max - length($out));
            $truncated = 1;
            return 0;
        }
        $out .= $entry;
        return 1;
    };
    my ($go, $partial, $over) = (1, "", 0);
    while ($go) {
        my $got = sysread($fh, my $buf, 65536);
        if (!defined $got) { close $fh; return (0, "no se pudo leer $path: $!", undef, 0); }
        last if $got == 0;
        my $pos = 0;
        while ($go) {
            my $i = index($buf, "\n", $pos);
            my $piece = $i >= 0 ? substr($buf, $pos, $i - $pos) : substr($buf, $pos);
            if (!$over) {
                my $room = $max - length($partial);
                if (length($piece) > $room) {
                    $partial .= substr($piece, 0, $room);
                    ($over, $truncated) = (1, 1);
                } else {
                    $partial .= $piece;
                }
            }
            last if $i < 0;
            $go = $emit->($partial);
            ($partial, $over, $pos) = ("", 0, $i + 1);
        }
    }
    $emit->($partial) if $go && length $partial;
    close $fh;
    return (1, $out, undef, $truncated);
}

sub op_write {
    my $req = shift;
    my ($path, $err) = checked_path($req->{file_path});
    return (0, $err, undef, 0) if defined $err;
    my $kind = regular_file($path);
    return (0, $kind, undef, 0) if defined $kind;
    my $content = $req->{content};
    return (0, "falta content", undef, 0) unless defined $content && !ref $content;
    utf8::encode($content);
    my $werr = spit($path, $content);
    return (0, $werr, undef, 0) if defined $werr;
    return (1, "escrito $path (" . length($content) . " bytes)", undef, 0);
}

sub op_edit {
    my $req = shift;
    my ($path, $err) = checked_path($req->{file_path});
    return (0, $err, undef, 0) if defined $err;
    my ($old, $new) = ($req->{old_string}, $req->{new_string});
    return (0, "faltan old_string/new_string", undef, 0)
        unless defined $old && defined $new && !ref $old && !ref $new && $old ne "";
    utf8::encode($old);
    utf8::encode($new);
    my $kind = regular_file($path);
    return (0, $kind, undef, 0) if defined $kind;
    return (0, "$path supera " . ($max_edit_bytes >> 20) . " MiB; editalo con Bash", undef, 0)
        if (-s $path // 0) > $max_edit_bytes;
    my ($data, $rerr) = slurp($path);
    return (0, $rerr, undef, 0) if defined $rerr;
    my $count = () = $data =~ /\Q$old\E/g;
    return (0, "old_string no aparece en $path", undef, 0) if $count == 0;
    return (0, "old_string aparece $count veces en $path; usá replace_all o más contexto", undef, 0)
        if $count > 1 && !$req->{replace_all};
    if ($req->{replace_all}) {
        $data =~ s/\Q$old\E/$new/g;
    } else {
        $data =~ s/\Q$old\E/$new/;
    }
    my $werr = spit($path, $data);
    return (0, $werr, undef, 0) if defined $werr;
    return (1, "editado $path ($count reemplazo" . ($count == 1 ? "" : "s") . ")", undef, 0);
}

my %ops = (bash => \&op_bash, read => \&op_read, write => \&op_write, edit => \&op_edit);

while (my $line = <STDIN>) {
    next unless $line =~ /\S/;
    my $req = eval { $json_in->decode($line) };
    if (ref $req ne "HASH") {
        reply(undef, 0, "pedido ilegible", undef, 0);
        next;
    }
    my $op = $req->{op} // "";
    last if $op eq "exit";
    $current_id = $req->{id};
    my $handler = $ops{$op};
    if (!$handler) {
        reply($req->{id}, 0, "operación desconocida: $op", undef, 0);
        next;
    }
    my @r = eval { $handler->($req) };
    @r = (0, "error interno: $@", undef, 0) unless @r;
    reply($req->{id}, @r);
}
exit 0;
