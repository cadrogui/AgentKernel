# Relay de la corrida dentro del contenedor (ADR-0019, ADR-0029; QA D3 de E3-S3).
# `DockerLauncher` lo corre como `perl -e <este archivo> <cli> <args...>` con el contenedor
# como root (sin capacidades salvo SETUID/SETGID). Embebido en `ak_supervisor::rtk::RELAY`.
#
# 1. Lanza la CLI como `agent` con stdout y stderr en socketpairs propios. Un socket no se
#    puede reabrir por /proc/<pid>/fd/N (ENXIO), y el stdout real del contenedor solo lo tienen
#    procesos de root (tini y este relay), que `agent` no puede abrir. Así una herramienta del
#    agente no inyecta líneas en el stream que parsea el worker.
# 2. Reenvía los sockets a stdout/stderr del contenedor hasta EOF.
# 3. Cuando la CLI termina, mata todo lo que quede de `agent` (procesos en segundo plano que
#    retendrían el socket o escribirían después del `result`).
# 4. Corre `rtk gain` como `agent` y escribe la línea `ak_rtk_gain` (textos escapados como
#    strings JSON). Sale con el código de la CLI.
# Si no corre como root (tests en el host), no cambia de usuario.
use strict;
use warnings;
use Socket;
use IO::Select;
use POSIX ();

my @pw = getpwnam("agent");
my ($uid, $gid, $home) = @pw ? @pw[2, 3, 7] : (undef, undef, undef);

sub drop {
    return if $> != 0;
    defined $uid or POSIX::_exit(126);
    $) = "$gid $gid";
    POSIX::setgid($gid) or POSIX::_exit(126);
    POSIX::setuid($uid) or POSIX::_exit(126);
    ($< == $uid && $> == $uid) or POSIX::_exit(126);
    $ENV{HOME} = $home;
    $ENV{USER} = $ENV{LOGNAME} = "agent";
}

sub write_all {
    my ($fh, $buf) = @_;
    while (length $buf) {
        my $n = syswrite($fh, $buf);
        return unless defined $n;
        substr($buf, 0, $n) = "";
    }
}

sub as_agent {
    my $pid = open(my $fh, "-|");
    return undef unless defined $pid;
    if (!$pid) {
        open(STDERR, ">", "/dev/null");
        open(STDIN, "<", "/dev/null");
        drop();
        exec { $_[0] } @_ or POSIX::_exit(127);
    }
    local $/;
    my $out = <$fh>;
    close $fh;
    return $? == 0 ? $out : undef;
}

sub esc {
    my $s = shift // "";
    $s =~ s/([\\"])/\\$1/g;
    $s =~ s/\n/\\n/g;
    $s =~ s/\t/ /g;
    $s =~ s/[\x00-\x1f\x7f]//g;
    return $s;
}

socketpair(my $out_r, my $out_w, AF_UNIX, SOCK_STREAM, PF_UNSPEC) or die "socketpair: $!\n";
socketpair(my $err_r, my $err_w, AF_UNIX, SOCK_STREAM, PF_UNSPEC) or die "socketpair: $!\n";
my $cli = fork();
die "fork: $!\n" unless defined $cli;
if (!$cli) {
    close $out_r;
    close $err_r;
    open(STDOUT, ">&", $out_w) or POSIX::_exit(127);
    open(STDERR, ">&", $err_w) or POSIX::_exit(127);
    close $out_w;
    close $err_w;
    drop();
    exec { $ARGV[0] } @ARGV or POSIX::_exit(127);
}
close $out_w;
close $err_w;

my $sel = IO::Select->new($out_r, $err_r);
my $status;
my $swept = 0;
while ($sel->count) {
    for my $fh ($sel->can_read(0.2)) {
        my $n = sysread($fh, my $buf, 65536);
        if (!$n) {
            $sel->remove($fh);
            next;
        }
        write_all(fileno($fh) == fileno($out_r) ? \*STDOUT : \*STDERR, $buf);
    }
    if (!defined $status && waitpid($cli, POSIX::WNOHANG()) == $cli) {
        $status = $?;
    }
    if (defined $status && !$swept) {
        $swept = 1;
        # Matar a los procesos de `agent` exige ser `agent` (root sin CAP_KILL no puede).
        my $k = fork();
        if (defined $k && !$k) {
            drop();
            if ($> != 0 && defined $uid && $> == $uid) {
                # Segundo barrido (QA): lo que se haya creado durante el primero.
                for (1 .. 2) {
                    kill "KILL", -1;
                    select(undef, undef, undef, 0.05);
                }
            }
            POSIX::_exit(0);
        }
        waitpid($k, 0) if $k;
    }
}
if (!defined $status) {
    waitpid($cli, 0);
    $status = $?;
}

my $raw = as_agent("rtk", "gain", "--format", "json");
if (defined $raw) {
    my $history = as_agent("rtk", "gain", "--history");
    write_all(\*STDOUT,
        '{"type":"ak_rtk_gain","raw":"' . esc($raw) . '","history":"' . esc($history) . "\"}\n");
}
exit($status & 127 ? 128 + ($status & 127) : $status >> 8);
