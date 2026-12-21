"""Independent decoder for recorded NFSv4.1 COMPOUND conversations.

A capture is a sequence of frames, each a big-endian u32 length and an unframed RPC message,
alternating CALL and REPLY (crates/verify/src/wire/transport.rs). This module reads those bytes with
its own XDR reader and the operation layouts of RFC 8881 §18 written below as data. It imports no
server, verifier or pynfs code, so a server bug cannot reach it.

A family lane extends coverage by adding a layout string to ARGS and RESULTS, not by writing code.
Layout grammar (RFC 4506 XDR, reduced):
    u32 i32 u64 i64 bool opaque str      scalar and variable-length opaque
    bN                                   fixed opaque of N bytes
    [T]                                  counted array
    ?T                                   XDR optional (bool, then T)
    list(T)                              XDR optional-data list (RFC 4506 §4.19 `T *next`): each T is
                                         preceded by TRUE, and the list ends at the first FALSE
    {a:T b:T}                            struct, fields in order
    switch(f){0:T 1:T *:T}               union selected by the earlier sibling field f
    void                                 nothing
"""
import re
import struct

OPS = {n: s for n, s in enumerate((
    "ACCESS CLOSE COMMIT CREATE DELEGPURGE DELEGRETURN GETATTR GETFH LINK LOCK LOCKT LOCKU LOOKUP LOOKUPP "
    "NVERIFY OPEN OPENATTR OPEN_CONFIRM OPEN_DOWNGRADE PUTFH PUTPUBFH PUTROOTFH READ READDIR READLINK REMOVE "
    "RENAME RENEW RESTOREFH SAVEFH SECINFO SETATTR SETCLIENTID SETCLIENTID_CONFIRM VERIFY WRITE "
    "RELEASE_LOCKOWNER BACKCHANNEL_CTL BIND_CONN_TO_SESSION EXCHANGE_ID CREATE_SESSION DESTROY_SESSION "
    "FREE_STATEID GET_DIR_DELEGATION GETDEVICEINFO GETDEVICELIST LAYOUTCOMMIT LAYOUTGET LAYOUTRETURN "
    "SECINFO_NO_NAME SEQUENCE SET_SSV TEST_STATEID WANT_DELEGATION DESTROY_CLIENTID RECLAIM_COMPLETE").split(), 3)}
OPS[10044] = "ILLEGAL"
STATUS = {0: "OK", 1: "PERM", 2: "NOENT", 5: "IO", 6: "NXIO", 13: "ACCESS", 17: "EXIST", 18: "XDEV",
          20: "NOTDIR", 21: "ISDIR", 22: "INVAL", 27: "FBIG", 28: "NOSPC", 30: "ROFS", 31: "MLINK",
          63: "NAMETOOLONG", 66: "NOTEMPTY", 69: "DQUOT", 70: "STALE"}
STATUS.update({10000 + n: s for n, s in enumerate((
    "", "BADHANDLE", "", "BAD_COOKIE", "NOTSUPP", "TOOSMALL", "SERVERFAULT", "BADTYPE", "DELAY", "SAME",
    "DENIED", "EXPIRED", "LOCKED", "GRACE", "FHEXPIRED", "SHARE_DENIED", "WRONGSEC", "CLID_INUSE", "RESOURCE",
    "MOVED", "NOFILEHANDLE", "MINOR_VERS_MISMATCH", "STALE_CLIENTID", "STALE_STATEID", "OLD_STATEID",
    "BAD_STATEID", "BAD_SEQID", "NOT_SAME", "LOCK_RANGE", "SYMLINK", "RESTOREFH", "LEASE_MOVED",
    "ATTRNOTSUPP", "NO_GRACE", "RECLAIM_BAD", "RECLAIM_CONFLICT", "BADXDR", "LOCKS_HELD", "OPENMODE",
    "BADOWNER", "BADCHAR", "BADNAME", "BAD_RANGE", "LOCK_NOTSUPP", "OP_ILLEGAL", "DEADLOCK", "FILE_OPEN",
    "ADMIN_REVOKED", "CB_PATH_DOWN", "BADIOMODE", "BADLAYOUT", "BAD_SESSION_DIGEST", "BADSESSION", "BADSLOT",
    "COMPLETE_ALREADY", "CONN_NOT_BOUND_TO_SESSION", "DELEG_ALREADY_WANTED", "BACK_CHAN_BUSY",
    "LAYOUTTRYLATER", "LAYOUTUNAVAILABLE", "NOMATCHING_LAYOUT", "RECALLCONFLICT", "UNKNOWN_LAYOUTTYPE",
    "SEQ_MISORDERED", "SEQUENCE_POS", "REQ_TOO_BIG", "REP_TOO_BIG", "REP_TOO_BIG_TO_CACHE",
    "RETRY_UNCACHED_REP", "UNSAFE_COMPOUND", "TOO_MANY_OPS", "OP_NOT_IN_SESSION", "HASH_ALG_UNSUPP", "",
    "CLIENTID_BUSY", "PNFS_IO_HOLE", "SEQ_FALSE_RETRY", "BAD_HIGH_SLOT", "DEADSESSION", "ENCR_ALG_UNSUPP",
    "PNFS_NO_LAYOUT", "NOT_ONLY_OP", "WRONG_CRED", "WRONG_TYPE", "DIRDELEG_UNAVAIL", "REJECT_DELEG_WANT",
    "RETURNCONFLICT", "DELEG_REVOKED", "PARTNER_NOTSUPP", "PARTNER_NO_AUTH", "UNION_NOTSUPP",
    "OFFLOAD_DENIED", "WRONG_LFS", "BADLABEL", "OFFLOAD_NO_REQS", "NOXATTR", "XATTR2BIG")) if s})
# RFC 5531 §9 accept_stat: how an RPC server says it could not run a call it accepted.
ACCEPT = {0: "SUCCESS", 1: "PROG_UNAVAIL", 2: "PROG_MISMATCH", 3: "PROC_UNAVAIL", 4: "GARBAGE_ARGS", 5: "SYSTEM_ERR"}
NAME_OF_STATUS = {name: code for code, name in STATUS.items()}
NAME_OF_OP = {name: code for code, name in OPS.items()}

CHANNEL = ("{ca_headerpadsize:u32 ca_maxrequestsize:u32 ca_maxresponsesize:u32 ca_maxresponsesize_cached:u32 "
           "ca_maxoperations:u32 ca_maxrequests:u32 ca_rdma_ird:[u32]}")
CB_SEC = ("[{cb_secflavor:u32 body:switch(cb_secflavor){0:void 1:{stamp:u32 machinename:str uid:u32 gid:u32 gids:[u32]} "
          "6:{gcbp_service:u32 gcbp_handle_from_server:opaque gcbp_handle_from_client:opaque}}}]")
IMPL_ID = "[{nii_domain:str nii_name:str nii_date_seconds:i64 nii_date_nseconds:u32}]"
BITMAPS = "{spo_must_enforce:[u32] spo_must_allow:[u32]}"
STATEID = "{seqid:u32 other:b12}"
OWNER = "{clientid:u64 owner:opaque}"
FATTR = "{attrmask:[u32] attr_vals:opaque}"
NFSACE = "{type:u32 flag:u32 access_mask:u32 who:str}"
CREATEHOW = "switch(mode){0:FATTR 1:FATTR 2:{verf:b8} 3:{verf:b8 attrs:FATTR}}".replace("FATTR", FATTR)
OPEN_ARGS = (f"{{seqid:u32 share_access:u32 share_deny:u32 owner:{OWNER} "
             "openhow:{opentype:u32 how:switch(opentype){1:{mode:u32 createattrs:CREATEHOW} *:void}} "
             "claim:{claim_type:u32 body:switch(claim_type){0:{file:str} 1:{delegate_type:u32} "
             "2:{delegate_stateid:STATEID file:str} 3:{file:str} 4:void 5:{delegate_stateid:STATEID} 6:void}}}"
             ).replace("CREATEHOW", CREATEHOW).replace("STATEID", STATEID)
OPEN_RESULT = ("{stateid:STATEID cinfo:{atomic:bool before:u64 after:u64} rflags:u32 attrset:[u32] "
               "delegation:{type:u32 body:switch(type){0:void 1:{stateid:STATEID recall:bool permissions:ACE} "
               "2:{stateid:STATEID recall:bool space_limit:{limitby:u32 limit:switch(limitby){1:{filesize:u64} "
               "2:{num_blocks:u32 bytes_per_block:u32}}} permissions:ACE} "
               "3:{why:u32 push:switch(why){1:{will_push:bool} 2:{will_signal:bool} *:void}}}}}"
               ).replace("ACE", NFSACE).replace("STATEID", STATEID)
CHANGE_INFO = "{atomic:bool before:u64 after:u64}"
SPECDATA = "{specdata1:u32 specdata2:u32}"
# Operation layouts (RFC 8881 §18, XDR in RFC 5662). Extend, never restate in code.
ARGS = {
    "SEQUENCE": "{sa_sessionid:b16 sa_sequenceid:u32 sa_slotid:u32 sa_highest_slotid:u32 sa_cachethis:bool}",
    "EXCHANGE_ID": ("{eia_clientowner:{co_verifier:b8 co_ownerid:opaque} eia_flags:u32 spa_how:u32 "
                    f"eia_state_protect:switch(spa_how){{0:void 1:{BITMAPS} 2:{{spo_ops:{BITMAPS} "
                    "ssp_hash_algs:[opaque] ssp_encr_algs:[opaque] ssp_window:u32 ssp_num_gss_handles:u32} "
                    f"}} eia_client_impl_id:{IMPL_ID}}}"),
    "CREATE_SESSION": ("{csa_clientid:u64 csa_sequence:u32 csa_flags:u32 "
                       f"csa_fore_chan_attrs:{CHANNEL} csa_back_chan_attrs:{CHANNEL} csa_cb_program:u32 "
                       f"csa_sec_parms:{CB_SEC}}}"),
    "DESTROY_SESSION": "{dsa_sessionid:b16}",
    "BIND_CONN_TO_SESSION": "{bctsa_sessid:b16 bctsa_dir:u32 bctsa_use_conn_in_rdma_mode:bool}",
    "DESTROY_CLIENTID": "{dca_clientid:u64}",
    "RECLAIM_COMPLETE": "{rca_one_fs:bool}",
    "BACKCHANNEL_CTL": f"{{bca_cb_program:u32 bca_sec_parms:{CB_SEC}}}",
    "PUTFH": "{object:opaque}", "PUTROOTFH": "void", "PUTPUBFH": "void", "GETFH": "void",
    "SAVEFH": "void", "RESTOREFH": "void", "LOOKUPP": "void",
    "COMMIT": "{offset:u64 count:u32}",
    "OPEN": OPEN_ARGS,
    "OPEN_DOWNGRADE": f"{{open_stateid:{STATEID} seqid:u32 share_access:u32 share_deny:u32}}",
    "CLOSE": f"{{seqid:u32 open_stateid:{STATEID}}}",
    "LOCK": (f"{{locktype:u32 reclaim:bool offset:u64 length:u64 locker:{{new_lock_owner:bool "
             f"body:switch(new_lock_owner){{True:{{open_seqid:u32 open_stateid:{STATEID} lock_seqid:u32 lock_owner:{OWNER}}} "
             f"False:{{lock_stateid:{STATEID} lock_seqid:u32}}}}}}}}"),
    "LOCKT": f"{{locktype:u32 offset:u64 length:u64 owner:{OWNER}}}",
    "LOCKU": f"{{locktype:u32 seqid:u32 lock_stateid:{STATEID} offset:u64 length:u64}}",
    "RELEASE_LOCKOWNER": f"{{lock_owner:{OWNER}}}",
    "FREE_STATEID": f"{{stateid:{STATEID}}}",
    "TEST_STATEID": f"{{stateids:[{STATEID}]}}",
    "LOOKUP": "{objname:str}",
    "GETATTR": "{attr_request:[u32]}",
    "WRITE": f"{{stateid:{STATEID} offset:u64 stable:u32 data:opaque}}",
    "READ": f"{{stateid:{STATEID} offset:u64 count:u32}}",
    "SETATTR": f"{{stateid:{STATEID} obj_attributes:{FATTR}}}",
    # §18.13, §18.4 (createtype4: NF4LNK 5, NF4BLK 3, NF4CHR 4; other types carry nothing), §18.25, §18.9,
    # §18.26, §18.24, §18.7, §18.1, §18.23.
    "CREATE": ("{objtype:{type:u32 body:switch(type){5:{linkdata:str} 3:" + SPECDATA + " 4:" + SPECDATA
               + " *:void}} objname:str createattrs:" + FATTR + "}"),
    "REMOVE": "{target:str}", "LINK": "{newname:str}", "RENAME": "{oldname:str newname:str}",
    "NVERIFY": "{obj_attributes:" + FATTR + "}", "VERIFY": "{obj_attributes:" + FATTR + "}",
    "READLINK": "void", "GETATTR": "{attr_request:[u32]}", "ACCESS": "{access:u32}",
    "READDIR": "{cookie:u64 cookieverf:b8 dircount:u32 maxcount:u32 attr_request:[u32]}",
}
RESULTS = {
    "SEQUENCE": ("{sr_sessionid:b16 sr_sequenceid:u32 sr_slotid:u32 sr_highest_slotid:u32 "
                 "sr_target_highest_slotid:u32 sr_status_flags:u32}"),
    "EXCHANGE_ID": ("{eir_clientid:u64 eir_sequenceid:u32 eir_flags:u32 spa_how:u32 "
                    f"eir_state_protect:switch(spa_how){{0:void 1:{BITMAPS} 2:{{spi_ops:{BITMAPS} spi_hash_alg:u32 "
                    "spi_encr_alg:u32 spi_ssv_len:u32 spi_window:u32 spi_handles:[opaque]} "
                    "} eir_server_owner:{so_minor_id:u64 so_major_id:opaque} eir_server_scope:opaque "
                    f"eir_server_impl_id:{IMPL_ID}}}"),
    "CREATE_SESSION": (f"{{csr_sessionid:b16 csr_sequence:u32 csr_flags:u32 csr_fore_chan_attrs:{CHANNEL} "
                       f"csr_back_chan_attrs:{CHANNEL}}}"),
    "BIND_CONN_TO_SESSION": "{bctsr_sessid:b16 bctsr_dir:u32 bctsr_use_conn_in_rdma_mode:bool}",
    "DESTROY_SESSION": "void", "DESTROY_CLIENTID": "void", "RECLAIM_COMPLETE": "void", "BACKCHANNEL_CTL": "void",
    "PUTFH": "void", "PUTROOTFH": "void", "PUTPUBFH": "void", "SAVEFH": "void", "RESTOREFH": "void",
    "LOOKUPP": "void", "GETFH": "{object:opaque}", "COMMIT": "{writeverf:b8}",
    "OPEN": OPEN_RESULT,
    "OPEN_DOWNGRADE": f"{{open_stateid:{STATEID}}}",
    "CLOSE": f"{{open_stateid:{STATEID}}}",
    "LOCK": f"{{lock_stateid:{STATEID}}}",
    "LOCKT": "void",
    "LOCKU": f"{{lock_stateid:{STATEID}}}",
    "FREE_STATEID": "void",
    "TEST_STATEID": "{status_codes:[u32]}",
    "GETATTR": f"{{obj_attributes:{FATTR}}}",
    "LOOKUP": "void", "WRITE": "{count:u32 committed:u32 writeverf:b8}", "READ": "{eof:bool data:opaque}",
    "SETATTR": "{attrsset:[u32]}",
    # RFC 8881 §18.29 secinfo4, shared by SECINFO and SECINFO_NO_NAME; 6 is RPCSEC_GSS (RFC 2203).
    "SECINFO_NO_NAME": "[{flavor:u32 flavor_info:switch(flavor){6:{oid:opaque qop:u32 service:u32} *:void}}]",
    "CREATE": "{cinfo:" + CHANGE_INFO + " attrset:[u32]}", "REMOVE": "{cinfo:" + CHANGE_INFO + "}",
    "LINK": "{cinfo:" + CHANGE_INFO + "}",
    "RENAME": "{source_cinfo:" + CHANGE_INFO + " target_cinfo:" + CHANGE_INFO + "}",
    "READLINK": "{link:str}",
    "ACCESS": "{supported:u32 access:u32}", "NVERIFY": "void", "VERIFY": "void",
    # §18.23.2: READDIR4resok is the verifier, then dirlist4 (entry4 *entries, bool eof); entry4's
    # nextentry is the optional-data list.
    "READDIR": "{cookieverf:b8 entries:list({cookie:u64 name:str attrs:" + FATTR + "}) eof:bool}",
}
# A status other than OK carries no body unless listed here (RFC 8881 §15.2 and the operation's own XDR).
# Keyed `OPERATION:STATUS`, or `OPERATION:*` for every status: LOCK4denied (RFC 8881 §18.10.2) accompanies NFS4ERR_DENIED only.
DENIED = f"{{offset:u64 length:u64 locktype:u32 owner:{OWNER}}}"
# SETATTR4res carries attrsset whatever the status (RFC 8881 §18.30.2).
ERROR_BODIES = {"LOCK:DENIED": DENIED, "LOCKT:DENIED": DENIED, "SETATTR:*": "{attrsset:[u32]}"}


class WireError(ValueError):
    """The bytes are not a well-formed capture or message."""


class Reader:
    def __init__(self, data):
        self.data, self.pos = bytes(data), 0

    def take(self, n):
        if n < 0 or self.pos + n > len(self.data):
            raise WireError(f"truncated at byte {self.pos}")
        chunk = self.data[self.pos:self.pos + n]
        self.pos += n
        return chunk

    def u32(self):
        return struct.unpack(">I", self.take(4))[0]

    def i32(self):
        return struct.unpack(">i", self.take(4))[0]

    def u64(self):
        return struct.unpack(">Q", self.take(8))[0]

    def i64(self):
        return struct.unpack(">q", self.take(8))[0]

    def bool(self):
        value = self.u32()
        if value > 1:
            raise WireError(f"boolean {value} at byte {self.pos - 4}")
        return bool(value)

    def opaque(self):
        n = self.u32()
        body = self.take(n)
        if any(self.take(-n % 4)):
            raise WireError(f"nonzero XDR padding at byte {self.pos}")
        return body

    def end(self):
        if self.pos != len(self.data):
            raise WireError(f"{len(self.data) - self.pos} trailing bytes")


# ---- layout interpreter -------------------------------------------------------------------------

_TOKEN = re.compile(r"\s*(switch\(|list\(|[{}\[\]?():*,]|[A-Za-z_][A-Za-z0-9_]*|[0-9]+)")


def _tokens(text):
    pos, out = 0, []
    while pos < len(text):
        match = _TOKEN.match(text, pos)
        if not match:
            if text[pos:].strip():
                raise ValueError(f"bad layout at {text[pos:pos + 12]!r}")
            break
        out.append(match[1])
        pos = match.end()
    return out


def parse_layout(text):
    """Layout text to a nested tuple tree. Raises ValueError on a malformed layout."""
    tokens = _tokens(text)
    index = 0

    def peek():
        return tokens[index] if index < len(tokens) else None

    def eat(expected=None):
        nonlocal index
        token = peek()
        if token is None or (expected is not None and token != expected):
            raise ValueError(f"layout expected {expected!r}, got {token!r} in {text!r}")
        index += 1
        return token

    def kind():
        token = eat()
        if token == "[":
            inner = kind()
            eat("]")
            return ("array", inner)
        if token == "?":
            return ("optional", kind())
        if token == "list(":
            inner = kind()
            eat(")")
            return ("list", inner)
        if token == "{":
            fields = []
            while peek() != "}":
                name = eat()
                eat(":")
                fields.append((name, kind()))
            eat("}")
            return ("struct", tuple(fields))
        if token == "switch(":
            field = eat()
            eat(")")
            eat("{")
            arms = {}
            while peek() != "}":
                label = eat()
                eat(":")
                arms[label] = kind()
            eat("}")
            return ("switch", field, arms)
        if token in ("u32", "i32", "u64", "i64", "bool", "opaque", "str", "void"):
            return (token,)
        if re.fullmatch(r"b[0-9]+", token):
            return ("fixed", int(token[1:]))
        raise ValueError(f"unknown layout type {token!r} in {text!r}")

    tree = kind()
    if peek() is not None:
        raise ValueError(f"trailing layout {peek()!r}")
    return tree


def decode_layout(reader, tree, scope=None):
    tag = tree[0]
    if tag == "void":
        return None
    if tag in ("u32", "i32", "u64", "i64", "bool", "opaque"):
        return getattr(reader, tag)()
    if tag == "str":
        return reader.opaque().decode("utf-8", "backslashreplace")
    if tag == "fixed":
        return reader.take(tree[1])
    if tag == "array":
        count = reader.u32()
        if count > 1 << 16:
            raise WireError(f"array of {count}")
        return [decode_layout(reader, tree[1]) for _ in range(count)]
    if tag == "list":
        out = []
        while reader.bool():
            if len(out) >= 1 << 16:
                raise WireError(f"list of more than {1 << 16}")
            out.append(decode_layout(reader, tree[1]))
        return out
    if tag == "optional":
        return decode_layout(reader, tree[1]) if reader.bool() else None
    if tag == "struct":
        out = {}
        for name, field in tree[1]:
            out[name] = decode_layout(reader, field, out)
        return out
    if tag == "switch":
        selector = str((scope or {}).get(tree[1]))
        arm = tree[2].get(selector, tree[2].get("*"))
        if arm is None:
            raise WireError(f"no union arm for {tree[1]}={selector}")
        return decode_layout(reader, arm, scope)
    raise ValueError(f"bad layout node {tag}")


_PARSED = {}


def layout(table, name):
    key = (id(table), name)
    if key not in _PARSED:
        _PARSED[key] = parse_layout(table[name]) if name in table else None
    return _PARSED[key]


# ---- messages -----------------------------------------------------------------------------------

class Op:
    """One operation of a request or reply. `body` is None when the layout is unknown or void."""

    size = None  # bytes of a result body on the wire (RFC 8881 §18.23.3 maxcount bounds READDIR4resok)

    def __init__(self, name, status=None, body=None, status_at=None, size=None):
        self.name, self.status, self.body, self.status_at = name, status, body, status_at
        self.size = size

    def __getattr__(self, field):
        body = self.__dict__.get("body")
        if isinstance(body, dict) and field in body:
            return body[field]
        raise AttributeError(f"{self.name} has no field {field}")

    def __repr__(self):
        return f"{self.name}:{self.status}" if self.status else self.name


class Exchange:
    def __init__(self, xid, request, reply, index):
        self.xid, self.request, self.reply, self.index = xid, request, reply, index


class Message:
    def __init__(self, xid, ops, status=None, status_at=None, rpc=None, partial=None, tag=b"", cred=None):
        self.xid, self.ops, self.status, self.status_at = xid, ops, status, status_at
        self.rpc, self.partial, self.tag, self.cred = rpc, partial, tag, cred
        self.trailing = 0  # bytes of a call after its last operation (RFC 8881 §15.1.1.1; a row asserts them)
        self.accept_at = None  # byte offset of a reply's accept_stat word, for the tamper controls


def frames(capture):
    """Split a capture into its frames. Raises WireError when any frame is cut short."""
    out, pos = [], 0
    while pos < len(capture):
        if pos + 4 > len(capture):
            raise WireError(f"truncated frame header at byte {pos}")
        (n,) = struct.unpack(">I", capture[pos:pos + 4])
        if pos + 4 + n > len(capture):
            raise WireError(f"truncated frame at byte {pos}")
        out.append((pos + 4, capture[pos + 4:pos + 4 + n]))
        pos += 4 + n
    return out


def decode_call(data):
    r = Reader(data)
    xid = r.u32()
    if r.u32() != 0:
        raise WireError("not a CALL")
    if (r.u32(), r.u32(), r.u32(), r.u32()) != (2, 100003, 4, 1):
        raise WireError("not an NFSv4 COMPOUND call")
    flavor, body = r.u32(), r.opaque()
    r.u32(), r.opaque()  # verifier
    tag, minor, count = r.opaque(), r.u32(), r.u32()
    if count > 1024:
        raise WireError(f"{count} operations")
    ops, partial = [], None
    for i in range(count):
        number = r.u32()
        name = OPS.get(number, f"OP{number}")
        tree = layout(ARGS, name)
        if tree is None:
            partial = f"no layout for {name} arguments"
            break
        try:
            ops.append(Op(name, body=decode_layout(r, tree)))
        except WireError as error:
            # A case may send malformed arguments on purpose (RFC 8881 §15.1.1.3 BADXDR rows).
            # The operation is named, its fields are unavailable and decoding stops here.
            ops.append(Op(name))
            partial = f"malformed {name} arguments: {error}"
            break
    message = Message(xid, ops, rpc={"flavor": flavor, "minor": minor}, partial=partial, tag=tag, cred=body)
    if partial is None and r.pos != len(r.data):
        # A case may send bytes after the final operation on purpose (RFC 8881 §16.2.3 rows). They are
        # recorded, never ignored: a row must assert `req.trailing` to accept them.
        message.trailing = len(r.data) - r.pos
        message.partial = f"{message.trailing} trailing bytes after the last operation"
    return message


def decode_reply(data):
    r = Reader(data)
    xid = r.u32()
    if r.u32() != 1:
        raise WireError("not a REPLY")
    stat = r.u32()
    if stat != 0:
        return Message(xid, [], rpc={"reply_stat": stat})
    r.u32(), r.opaque()  # verifier
    accept_at = r.pos
    accept = r.u32()
    if accept != 0:
        message = Message(xid, [], rpc={"accept_stat": accept})
        message.accept_at = accept_at
        return message
    status_at = r.pos
    status = STATUS.get(r.u32(), "UNKNOWN")
    tag, count = r.opaque(), r.u32()
    if count > 1024:
        raise WireError(f"{count} results")
    ops, partial = [], None
    for _ in range(count):
        number = r.u32()
        name = OPS.get(number, f"OP{number}")
        at = r.pos
        code = r.u32()
        state = STATUS.get(code, f"STATUS{code}")
        if code == 0:
            tree = layout(RESULTS, name)
        else:
            key = next((k for k in (f"{name}:{state}", f"{name}:*") if k in ERROR_BODIES), None)
            tree = layout(ERROR_BODIES, key) if key else parse_layout("void")
        if tree is None:
            ops.append(Op(name, state, None, at))
            partial = f"no layout for {name} results"
            break
        body = decode_layout(r, tree)
        ops.append(Op(name, state, body, at, r.pos - at - 4))
    if partial is None:
        r.end()
    return Message(xid, ops, status, status_at, rpc={}, partial=partial, tag=tag)


def exchanges(capture):
    """Pair every CALL with its REPLY. Every frame must pair and every XID must match."""
    parts = frames(capture)
    if len(parts) % 2:
        raise WireError("capture ends between a call and its reply")
    out = []
    for i in range(0, len(parts), 2):
        (_, call), (base, reply) = parts[i], parts[i + 1]
        request, answer = decode_call(call), decode_reply(reply)
        if request.xid != answer.xid:
            raise WireError(f"exchange {i // 2}: reply XID {answer.xid} answers call XID {request.xid}")
        if answer.status is not None:
            check_compound(answer, request, i // 2)
        answer.base = base
        out.append(Exchange(request.xid, request, answer, i // 2))
    return out


def check_compound(reply, request, index):
    """RFC 8881 §15.2: the COMPOUND status is the status of the last operation executed."""
    if reply.ops:
        if reply.status != reply.ops[-1].status:
            raise WireError(f"exchange {index}: COMPOUND status {reply.status} but last operation "
                            f"{reply.ops[-1].name} returned {reply.ops[-1].status}")
        if any(op.status != "OK" for op in reply.ops[:-1]):
            raise WireError(f"exchange {index}: an operation executed after a failure")
    if len(reply.ops) > len(request.ops) and request.partial is None:
        raise WireError(f"exchange {index}: more results than operations")
    for op, asked in zip(reply.ops, request.ops):
        if op.name != asked.name:
            raise WireError(f"exchange {index}: result {op.name} answers {asked.name}")


def outcome(message):
    """Normalised (operation, status) tuples of a reply, the shape two peers are compared in."""
    return tuple(f"{op.name}:{op.status}" for op in message.ops)
