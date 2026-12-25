"""8: a Kerberos volume. The client is the host's own kernel with a stock rpc.gssd (krb5i); its sandbox being paused is
the host's packets to the port being dropped. The server is built with the krb5i feature (bin/glidenfs-krb5)."""
import os, time
from bench import HOST, attempt, check, serving, sh, wait_for

REALM = "GNFS.TEST"
NAME = "krbsrv.test"


def realm(v):
    sh("hostnamectl", "set-hostname", "krbhost.test")
    with open("/etc/hosts", "a") as f:
        f.write(f"127.0.1.1 krbhost.test\n{HOST} {NAME}\n")
    with open("/etc/krb5.conf", "w") as f:
        f.write(f"[libdefaults]\n default_realm = {REALM}\n dns_lookup_kdc = false\n dns_canonicalize_hostname = false\n rdns = false\n"
                f"[realms]\n {REALM} = {{\n  kdc = 127.0.0.1\n }}\n[domain_realm]\n .test = {REALM}\n")
    sh("bash", "-c", f"printf 'pw\\npw\\n' | kdb5_util create -s -r {REALM}")
    os.makedirs("/etc/krb5kdc", exist_ok=True)
    sh("systemctl", "restart", "krb5-kdc")
    for p in (f"nfs/{NAME}", "nfs/krbhost.test", "alice"):
        sh("kadmin.local", "addprinc", "-randkey", f"{p}@{REALM}")
    sh("kadmin.local", "ktadd", "-k", "/etc/krb5.keytab", f"nfs/krbhost.test@{REALM}")
    sh("kadmin.local", "ktadd", "-k", "/tmp/alice.keytab", f"alice@{REALM}")
    keytab = f"{v.root}/private/keytab"
    sh("kadmin.local", "ktadd", "-k", keytab, f"nfs/{NAME}@{REALM}")
    os.chmod(keytab, 0o600)
    os.chown(keytab, 4294967294, 4294967294)
    sh("systemctl", "restart", "rpc-gssd")


def krb5(b, plant, cycles):
    v = b.volume(extra=["--identity", "1000:1000"])
    v.grant = [f"nfs/krbhost.test@{REALM}", f"alice@{REALM}"]
    os.chown(f"{v.root}/v000", 1000, 1000)
    realm(v)
    os.sync()
    L = b.launcher([v], plant=plant, flags=("--recovery", "--krb5i", f"nfs/{NAME}@{REALM}"), binary="glidenfs-krb5")
    serving(b, L, [v])
    mnt, alice = "/mnt/krb", ["setpriv", "--reuid=1000", "--regid=1000", "--clear-groups", "env", "KRB5CCNAME=FILE:/tmp/krb5cc_1000", "HOME=/tmp"]
    drop = ["OUTPUT", "-p", "tcp", "-d", HOST, "--dport", str(v.port), "-j", "DROP"]

    def across():
        os.makedirs(mnt, exist_ok=True)
        wait_for(lambda: not sh("mount", "-t", "nfs4", "-o", f"vers=4.1,proto=tcp,sec=krb5i,hard,port={v.port}", f"{NAME}:/v000", mnt, check=False)
                 and os.path.ismount(mnt), 120, "krb5i mount", every=1)
        check("sec=krb5i" in sh("findmnt", "-no", "OPTIONS", mnt), "not krb5i")
        os.chmod("/tmp/alice.keytab", 0o644)
        sh(*alice, "kinit", "-k", "-t", "/tmp/alice.keytab", f"alice@{REALM}")
        import subprocess
        holder = subprocess.Popen([*alice, "python3", "-c", f"""
import fcntl, os, sys
fd = os.open('{mnt}/held', os.O_RDWR | os.O_CREAT, 0o644)
fcntl.lockf(fd, fcntl.LOCK_EX)
os.write(fd, b'before'); os.fsync(fd)
print('ready', flush=True)
sys.stdin.readline()
os.write(fd, b'after'); os.fsync(fd)
print(os.pread(fd, 100, 0).decode(), flush=True)
"""], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        check(holder.stdout.readline().strip() == "ready", "the holder never got ready")
        mark = L.mark()
        sh("iptables", "-I", *drop)
        try:
            L.wait(v, r"-> Asleep", mark)
        finally:
            sh("iptables", "-D", *drop)
        check(not v.attached(), "asleep with a disk")
        holder.stdin.write("\n")
        holder.stdin.flush()
        said = holder.stdout.readline().strip()
        check(said == "beforeafter", f"the holder reads {said!r}")
        check(holder.wait(300) == 0, "the holder failed")
        sh("umount", mnt)
        return "slept and woke under rpc.gssd"
    attempt(b, "krb5", "across", "a krb5i mount with a locked open file across a sleep: the same fd writes and reads on", across)
