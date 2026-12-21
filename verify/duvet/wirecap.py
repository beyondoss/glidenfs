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
    fattr                                fattr4 (RFC 8881 §5.8): attrmask and attr_vals, plus `numbers` (the attribute
                                         numbers in the mask) and `attrs` ({number: value}, ATTRS below)

Direction. A capture frame is a big-endian u32 length followed by one RPC message. Bit 31 of the length word
(BACK) marks a frame of a server-originated exchange: a callback CALL (RFC 8881 §20) and the client's REPLY
to it. XIDs are independent in the two directions, so a CALL and its REPLY pair on (direction, XID) and a
callback may sit between a forechannel CALL and its REPLY.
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
# Callback operations (RFC 8881 §20.1 and §20.2): CB_COMPOUND carries these numbers, not OPS.
CB_OPS = {3: "CB_GETATTR", 4: "CB_RECALL", 5: "CB_LAYOUTRECALL", 6: "CB_NOTIFY", 7: "CB_PUSH_DELEG",
          8: "CB_RECALL_ANY", 9: "CB_RECALLABLE_OBJ_AVAIL", 10: "CB_RECALL_SLOT", 11: "CB_SEQUENCE",
          12: "CB_WANTS_CANCELLED", 13: "CB_NOTIFY_LOCK", 14: "CB_NOTIFY_DEVICEID", 10044: "CB_ILLEGAL"}
NFS_PROGRAM, NFS_VERSION = 100003, 4  # RFC 7530 §3 and RFC 8881 §16
BACK = 0x8000_0000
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
NAME_OF_CB_OP = {name: code for code, name in CB_OPS.items()}

# RPCSEC_GSS (RFC 2203 §5, RFC 5403 §2.2 and §3): numbers written out from the RFC XDR, not derived.
RPCSEC_GSS = 6
GSS_VERSIONS = (1, 2)  # RFC 5403: version 2 has the version 1 credential
GSS_PROCEDURES = {0: "DATA", 1: "INIT", 2: "CONTINUE_INIT", 3: "DESTROY", 4: "BIND_CHANNEL"}
GSS_SERVICES = {1: "none", 2: "integrity", 3: "privacy", 4: "channel_prot"}
GSS_MAJOR = {0: "COMPLETE", 1: "CONTINUE_NEEDED"}
# RFC 5531 §9 auth_stat values RFC 2203 §5.3.3.3 adds for a context the server does not accept.
AUTH_STAT = {1: "BADCRED", 2: "REJECTEDCRED", 3: "BADVERF", 4: "REJECTEDVERF", 5: "TOOWEAK",
             13: "RPCSEC_GSS_CREDPROBLEM", 14: "RPCSEC_GSS_CTXPROBLEM"}

CHANNEL = ("{ca_headerpadsize:u32 ca_maxrequestsize:u32 ca_maxresponsesize:u32 ca_maxresponsesize_cached:u32 "
           "ca_maxoperations:u32 ca_maxrequests:u32 ca_rdma_ird:[u32]}")
CB_SEC = ("[{cb_secflavor:u32 body:switch(cb_secflavor){0:void 1:{stamp:u32 machinename:str uid:u32 gid:u32 gids:[u32]} "
          "6:{gcbp_service:u32 gcbp_handle_from_server:opaque gcbp_handle_from_client:opaque}}}]")
IMPL_ID = "[{nii_domain:str nii_name:str nii_date_seconds:i64 nii_date_nseconds:u32}]"
BITMAPS = "{spo_must_enforce:[u32] spo_must_allow:[u32]}"
STATEID = "{seqid:u32 other:b12}"
OWNER = "{clientid:u64 owner:opaque}"
# Every fattr4 decodes the same way (decode_fattr), so a READDIR entry and a GETATTR reply compare equal.
FATTR = "fattr"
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
    "OPENATTR": "{createdir:bool}",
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
    "SECINFO": "{name:str}",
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
    "READLINK": "void", "GETATTR": "{attr_request:[u32]}", "ACCESS": "{access:u32}", "SECINFO": "{name:str}",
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
    "OPENATTR": "void",
    "OPEN_DOWNGRADE": f"{{open_stateid:{STATEID}}}",
    "CLOSE": f"{{open_stateid:{STATEID}}}",
    "LOCK": f"{{lock_stateid:{STATEID}}}",
    "LOCKT": "void",
    "LOCKU": f"{{lock_stateid:{STATEID}}}",
    "FREE_STATEID": "void",
    "TEST_STATEID": "{status_codes:[u32]}",
    "GETATTR": "{obj_attributes:fattr}",
    "LOOKUP": "void", "WRITE": "{count:u32 committed:u32 writeverf:b8}", "READ": "{eof:bool data:opaque}",
    "SETATTR": "{attrsset:[u32]}",
    # RFC 8881 §18.29 secinfo4, shared by SECINFO and SECINFO_NO_NAME; 6 is RPCSEC_GSS (RFC 2203).
    "SECINFO_NO_NAME": "[{flavor:u32 flavor_info:switch(flavor){6:{oid:opaque qop:u32 service:u32} *:void}}]",
    "SECINFO": "[{flavor:u32 flavor_info:switch(flavor){6:{oid:opaque qop:u32 service:u32} *:void}}]",
    "CREATE": "{cinfo:" + CHANGE_INFO + " attrset:[u32]}", "REMOVE": "{cinfo:" + CHANGE_INFO + "}",
    "LINK": "{cinfo:" + CHANGE_INFO + "}",
    "RENAME": "{source_cinfo:" + CHANGE_INFO + " target_cinfo:" + CHANGE_INFO + "}",
    "READLINK": "{link:str}",
    "ACCESS": "{supported:u32 access:u32}", "NVERIFY": "void", "VERIFY": "void",
    # §18.23.2: READDIR4resok is the verifier, then dirlist4 (entry4 *entries, bool eof); entry4's
    # nextentry is the optional-data list.
    "READDIR": "{cookieverf:b8 entries:list({cookie:u64 name:str attrs:" + FATTR + "}) eof:bool}",
}
# Callback operation layouts (RFC 8881 §20.2 CB_RECALL, §20.8 CB_RECALL_SLOT, §20.9 CB_SEQUENCE,
# §20.12 CB_NOTIFY_LOCK). A callback operation without a layout stops decoding at that operation.
REFERRING = "[{rcl_sessionid:b16 rcl_referring_calls:[{rc_sequenceid:u32 rc_slotid:u32}]}]"
CB_ARGS = {
    "CB_SEQUENCE": ("{csa_sessionid:b16 csa_sequenceid:u32 csa_slotid:u32 csa_highest_slotid:u32 "
                    f"csa_cachethis:bool csa_referring_call_lists:{REFERRING}}}"),
    "CB_RECALL": f"{{stateid:{STATEID} truncate:bool fh:opaque}}",
    "CB_RECALL_SLOT": "{rsa_target_highest_slotid:u32}",
    "CB_NOTIFY_LOCK": f"{{file:opaque lock_owner:{OWNER}}}",
    "CB_ILLEGAL": "void",
}
CB_RESULTS = {
    "CB_SEQUENCE": ("{csr_sessionid:b16 csr_sequenceid:u32 csr_slotid:u32 csr_highest_slotid:u32 "
                    "csr_target_highest_slotid:u32}"),
    "CB_RECALL": "void", "CB_RECALL_SLOT": "void", "CB_NOTIFY_LOCK": "void", "CB_ILLEGAL": "void",
}
# Attribute value layouts (RFC 8881 §5.8, XDR in RFC 5662), by attribute number. `supported_attrs` is
# decoded to the sorted list of attribute numbers its bitmap names. Attributes the server returns in
# ascending order; decoding stops at the first number without a layout and sets `attrs_stop`.
NFSTIME = "{seconds:i64 nseconds:u32}"
ATTRS = {0: "bitmap", 1: "u32", 2: "u32", 3: "u64", 4: "u64", 5: "bool", 6: "bool", 7: "bool",
         8: "{major:u64 minor:u64}", 9: "bool", 10: "u32", 11: "u32", 12: f"[{NFSACE}]", 13: "u32", 14: "bool",
         15: "bool", 16: "bool", 17: "bool", 18: "bool", 19: "opaque", 20: "u64", 21: "u64", 22: "u64",
         23: "u64", 25: "bool", 26: "bool", 27: "u64", 28: "u32", 29: "u32", 30: "u64", 31: "u64", 32: "str",
         33: "u32", 34: "bool", 35: "u32", 36: "str", 37: "str", 38: "u64", 39: "u64", 40: "u64",
         41: "{specdata1:u32 specdata2:u32}", 42: "u64", 43: "u64", 44: "u64", 45: "u64", 46: "bool",
         47: NFSTIME, 49: NFSTIME, 50: NFSTIME, 51: NFSTIME, 52: NFSTIME, 53: NFSTIME, 55: "u64"}
# A status other than OK carries no body unless listed here (RFC 8881 §15.2 and the operation's own XDR).
# Keyed `OPERATION:STATUS`, or `OPERATION:*` for every status: LOCK4denied (RFC 8881 §18.10.2) accompanies NFS4ERR_DENIED only.
DENIED = f"{{offset:u64 length:u64 locktype:u32 owner:{OWNER}}}"
# SETATTR4res carries attrsset whatever the status (RFC 8881 §18.30.2).
ERROR_BODIES = {"LOCK:DENIED": DENIED, "LOCKT:DENIED": DENIED, "SETATTR:*": "{attrsset:[u32]}"}


class WireError(ValueError):
    """The bytes are not a well-formed capture or message."""


class Reader:
    """Cursor over `data`. `limit` bounds a nested body (an RPCSEC_GSS databody_integ) in the same bytes,
    so every position stays an offset into the whole message."""

    def __init__(self, data, pos=0, limit=None):
        self.data, self.pos = bytes(data), pos
        self.limit = len(self.data) if limit is None else limit

    def take(self, n):
        if n < 0 or self.pos + n > self.limit:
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
        if self.pos != self.limit:
            raise WireError(f"{self.limit - self.pos} trailing bytes")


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
        if token in ("u32", "i32", "u64", "i64", "bool", "opaque", "str", "void", "fattr", "bitmap"):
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
    if tag == "bitmap":
        return bitmap_numbers([reader.u32() for _ in range(reader.u32())])
    if tag == "fattr":
        return decode_fattr(reader)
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


def bitmap_numbers(words):
    """Numbers of the bits set in a bitmap4 (RFC 8881 §3.3.7: bit n is word n // 32, value 1 << (n % 32))."""
    return [32 * i + bit for i, word in enumerate(words) for bit in range(32) if word >> bit & 1]


_ATTR_TREES = {}


def decode_fattr(reader):
    """fattr4: the mask and opaque values as sent, plus the values decoded by attribute number."""
    mask = [reader.u32() for _ in range(reader.u32())]
    if len(mask) > 1 << 8:
        raise WireError(f"attribute mask of {len(mask)} words")
    vals = reader.opaque()
    numbers = bitmap_numbers(mask)
    out = {"attrmask": mask, "attr_vals": vals, "numbers": numbers, "attrs": {}, "attrs_stop": None}
    inner = Reader(vals)
    for number in numbers:
        text = ATTRS.get(number)
        if text is None:
            out["attrs_stop"] = number
            return out
        tree = _ATTR_TREES.setdefault(number, parse_layout(text))
        try:
            out["attrs"][number] = decode_layout(inner, tree)
        except WireError as error:
            out["attrs_stop"] = f"{number}: {error}"
            return out
    if inner.pos != len(vals):
        out["attrs_stop"] = f"{len(vals) - inner.pos} bytes after the last attribute"
    return out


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
    def __init__(self, xid, request, reply, index, back=False):
        self.xid, self.request, self.reply, self.index, self.back = xid, request, reply, index, back
        self.frame = None  # position of the call in the capture's frames


class Message:
    def __init__(self, xid, ops, status=None, status_at=None, rpc=None, partial=None, tag=b"", cred=None):
        self.xid, self.ops, self.status, self.status_at = xid, ops, status, status_at
        self.rpc, self.partial, self.tag, self.cred = rpc, partial, tag, cred
        self.trailing = 0  # bytes of a call after its last operation (RFC 8881 §15.1.1.1; a row asserts them)
        self.accept_at = None  # byte offset of a reply's accept_stat word, for the tamper controls
        self.gss = None  # RPCSEC_GSS credential fields, and a reply's context-creation result
        self.verifier = None  # (flavor, body) of a reply's verifier; a GSS MIC is recorded, never verified


def frames(capture):
    """Split a capture into its frames: (offset of the message, message, server-originated).

    Raises WireError when any frame is cut short."""
    out, pos = [], 0
    while pos < len(capture):
        if pos + 4 > len(capture):
            raise WireError(f"truncated frame header at byte {pos}")
        (word,) = struct.unpack(">I", capture[pos:pos + 4])
        n = word & ~BACK
        if pos + 4 + n > len(capture):
            raise WireError(f"truncated frame at byte {pos}")
        out.append((pos + 4, capture[pos + 4:pos + 4 + n], bool(word & BACK)))
        pos += 4 + n
    return out


AUTH_SYS = 1  # RFC 5531 §8.2


def _auth_sys(body):
    """authsys_parms of RFC 5531 Appendix A (stamp, machinename<255>, uid, gid, gids<16>), or None for an
    empty credential body (a call may carry an empty AUTH_SYS credential). Any other body that is not
    exactly one authsys_parms is a malformed capture: raise, never guess a user."""
    if not body:
        return None
    c = Reader(body)
    parms = {"stamp": c.u32(), "machinename": c.opaque(), "uid": c.u32(), "gid": c.u32()}
    if len(parms["machinename"]) > 255:
        raise WireError(f"AUTH_SYS machinename of {len(parms['machinename'])} bytes (limit 255)")
    count = c.u32()
    if count > 16:
        raise WireError(f"AUTH_SYS with {count} gids (limit 16)")
    parms["gids"] = [c.u32() for _ in range(count)]
    c.end()
    return parms


def _call_header(r):
    """The RPC CALL header of RFC 5531 §9 up to and including the verifier."""
    xid = r.u32()
    if r.u32() != 0:
        raise WireError("not a CALL")
    rpc = {"rpcvers": r.u32(), "prog": r.u32(), "vers": r.u32(), "proc": r.u32()}
    flavor, body = r.u32(), r.opaque()
    rpc["flavor"], rpc["verf_flavor"] = flavor, r.u32()
    if flavor == AUTH_SYS:
        parms = _auth_sys(body)
        if parms is not None:
            rpc["auth_sys"] = parms
    verifier = r.opaque()
    return xid, rpc, body, verifier


def _compound_args(r, back):
    """tag, minor version, [callback_ident,] and the operations. Returns (tag, minor, ops, partial)."""
    args, names = (CB_ARGS, CB_OPS) if back else (ARGS, OPS)
    tag, minor = r.opaque(), r.u32()
    if back:
        r.u32()  # callback_ident
    count = r.u32()
    if count > 1024:
        raise WireError(f"{count} operations")
    ops, partial = [], None
    for _ in range(count):
        number = r.u32()
        name = names.get(number, f"OP{number}")
        tree = layout(args, name)
        if tree is None:
            # The operation is named (so its result is paired with it) and decoding stops here.
            ops.append(Op(name))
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
    return tag, minor, ops, partial


def _is_compound(rpc, back):
    """A call whose body is a COMPOUND: NFS program 4 procedure 1, or any callback program version 1 procedure 1."""
    if rpc["rpcvers"] != 2 or rpc["proc"] != 1:
        return False
    return rpc["vers"] == 1 if back else (rpc["prog"], rpc["vers"]) == (NFS_PROGRAM, NFS_VERSION)


def _is_null(rpc, back):
    if rpc["rpcvers"] != 2 or rpc["proc"] != 0:
        return False
    return rpc["vers"] == 1 if back else (rpc["prog"], rpc["vers"]) == (NFS_PROGRAM, NFS_VERSION)


def decode_gss_cred(body):
    """RFC 2203 §5.1 / RFC 5403 §2.2 credential: version, procedure, seq_num, service, handle."""
    r = Reader(body)
    version = r.u32()
    if version not in GSS_VERSIONS:
        raise WireError(f"RPCSEC_GSS version {version}")
    procedure, seq_num, service, handle = r.u32(), r.u32(), r.u32(), r.opaque()
    r.end()
    if procedure not in GSS_PROCEDURES:
        raise WireError(f"RPCSEC_GSS procedure {procedure}")
    if service not in GSS_SERVICES:
        raise WireError(f"RPCSEC_GSS service {service}")
    return {"version": version, "procedure": GSS_PROCEDURES[procedure], "seq_num": seq_num,
            "service": GSS_SERVICES[service], "handle": handle}


def gss_body(r, gss, message, direction):
    """The reader positioned on a data body, given the RPCSEC_GSS service (RFC 2203 §5.3.2, §5.3.3.4.2).

    svc_none and channel_prot (RFC 5403 §3.4): the body is in the clear. integrity: a databody_integ
    holds seq_num then the body, and must repeat the credential's seq_num; the checksum is recorded,
    never verified (the decoder has no keys). privacy: opaque, so the exchange decodes to nothing and
    `message.partial` says why. Returns None for an opaque body.
    """
    service = gss["service"]
    if service in ("none", "channel_prot"):
        return r
    if service == "privacy":
        gss["privacy_bytes"] = len(r.opaque())
        message.partial = "RPCSEC_GSS privacy body is encrypted (RFC 2203 §5.3.2.3): not decoded"
        return None
    start = r.pos + 4
    length = len(r.opaque())
    gss["checksum"] = r.opaque()
    inner = Reader(r.data, start, start + length)
    gss["seq_at"] = inner.pos
    gss["body_seq_num"] = inner.u32()
    if gss["body_seq_num"] != gss["seq_num"]:
        raise WireError(f"RPCSEC_GSS {direction} body seq_num {gss['body_seq_num']} differs from "
                        f"the credential's {gss['seq_num']} (RFC 2203 §5.3.2.2)")
    return inner


def gss_control_call(r, xid, rpc, body, gss):
    """A NULL-procedure call that creates, destroys or binds a context (RFC 2203 §5.2, RFC 5403 §3.3)."""
    message = Message(xid, [], rpc=rpc, cred=body)
    message.gss = gss
    if gss["procedure"] in ("INIT", "CONTINUE_INIT"):
        gss["token"] = r.opaque()  # rpc_gss_init_arg
    elif gss["procedure"] == "BIND_CHANNEL":
        v = Reader(gss["verifier"])  # rgss2_bind_chan_verf_args, in the verifier (RFC 5403 §3.3)
        gss["bind"] = {"prefix": v.opaque(), "hash_oid": v.opaque(), "mic": v.opaque()}
        v.end()
    r.end()
    return message


def gss_control_reply(r, request, reply):
    """The results of a context creation or channel binding (RFC 2203 §5.2.3, RFC 5403 §3.3)."""
    gss = request.gss
    out = {}
    if gss["procedure"] in ("INIT", "CONTINUE_INIT"):
        out = {"handle": r.opaque(), "major": r.u32(), "minor": r.u32(), "seq_window": r.u32(), "token": r.opaque()}
        out["major_name"] = GSS_MAJOR.get(out["major"], f"GSS{out['major']}")
    elif gss["procedure"] == "BIND_CHANNEL":
        v = Reader(reply.verifier[1])  # rgss2_bind_chan_verf_res
        out = {"stat": v.u32()}
        if out["stat"] in (1, 2):
            out["list"] = [v.opaque() for _ in range(v.u32())]
        elif out["stat"] != 0:
            raise WireError(f"rgss2_bind_chan_status {out['stat']}")
        out["mic"] = v.opaque()
        v.end()
    r.end()
    reply.gss = {**gss, "result": out}


def decode_call(data, back=False):
    """A CALL. A COMPOUND (or CB_COMPOUND when `back`) is decoded; NULL and any other call keep only the
    RPC header in `rpc` (rows read it as `req.rpc['prog']`). Call bodies this decoder does not know stay unread.
    An RPCSEC_GSS credential (RFC 2203 §5) is decoded into `gss`; an integrity body is read through it."""
    r = Reader(data)
    xid, rpc, cred, verifier = _call_header(r)
    gss = decode_gss_cred(cred) if rpc["flavor"] == RPCSEC_GSS and not back else None
    if gss is not None:
        gss["verifier"], gss["verifier_flavor"] = verifier, rpc["verf_flavor"]
        if gss["procedure"] != "DATA":
            if not _is_null(rpc, back):
                raise WireError("an RPCSEC_GSS control call is not the NULL procedure")
            return gss_control_call(r, xid, rpc, cred, gss)
    if _is_compound(rpc, back):
        message = Message(xid, [], rpc=rpc, cred=cred)
        message.gss = gss
        if gss is not None:
            r = gss_body(r, gss, message, "request")
            if r is None:
                return message
        tag, minor, ops, partial = _compound_args(r, back)
        rpc["minor"] = minor
        message.ops, message.partial, message.tag = ops, partial, tag
        if partial is None and r.pos != r.limit:
            # A case may send bytes after the final operation on purpose (RFC 8881 §16.2.3 rows). They are
            # recorded, never ignored: a row must assert `req.trailing` to accept them.
            message.trailing = r.limit - r.pos
            message.partial = f"{message.trailing} trailing bytes after the last operation"
        return message
    if _is_null(rpc, back):
        r.end()  # NULL takes no arguments (RFC 8881 §16.1, RFC 5531 §10)
        return Message(xid, [], rpc=rpc, cred=cred)
    return Message(xid, [], rpc=rpc, partial="not a call this decoder reads", cred=cred)


def decode_reply(data, request=None):
    """A REPLY to `request` (a decoded call; None means a forechannel COMPOUND)."""
    r = Reader(data)
    xid = r.u32()
    if r.u32() != 1:
        raise WireError("not a REPLY")
    back = bool(request and request.rpc.get("back"))
    stat = r.u32()
    if stat not in (0, 1):
        raise WireError(f"reply_stat {stat}")
    if stat != 0:
        rpc = {"reply_stat": stat, "reject_stat": r.u32()}
        if rpc["reject_stat"] == 0:  # RPC_MISMATCH
            rpc["low"], rpc["high"] = r.u32(), r.u32()
        else:  # AUTH_ERROR
            rpc["auth_stat"] = r.u32()
            rpc["auth_name"] = AUTH_STAT.get(rpc["auth_stat"], "UNKNOWN")
        r.end()
        return Message(xid, [], rpc=rpc)
    rpc = {"verf_flavor": r.u32()}
    verifier = (rpc["verf_flavor"], r.opaque())
    gss = getattr(request, "gss", None)
    accept_at = r.pos
    accept = r.u32()
    if accept != 0:
        rpc["accept_stat"] = accept
        if accept == 2:  # PROG_MISMATCH
            rpc["low"], rpc["high"] = r.u32(), r.u32()
        r.end()
        message = Message(xid, [], rpc=rpc)
        message.accept_at, message.verifier, message.gss = accept_at, verifier, gss  # for the tamper controls
        return message
    if gss is not None and gss["procedure"] != "DATA":
        message = Message(xid, [], rpc=rpc)
        message.accept_at, message.verifier, message.gss = accept_at, verifier, dict(gss)
        gss_control_reply(r, request, message)
        return message
    if request is not None and not _is_compound(request.rpc, back):
        if _is_null(request.rpc, back):
            r.end()  # void result
        message = Message(xid, [], rpc=rpc, partial=None if _is_null(request.rpc, back) else "not a reply this decoder reads")
        message.accept_at = accept_at  # a NULL reply's whole outcome is accept_stat SUCCESS
        return message
    results, names = (CB_RESULTS, CB_OPS) if back else (RESULTS, OPS)
    shell = Message(xid, [], rpc=rpc)
    if gss is not None:
        shell.accept_at, shell.verifier, shell.gss = accept_at, verifier, dict(gss)
        r = gss_body(r, shell.gss, shell, "reply")
        if r is None:
            return shell
    status_at = r.pos
    status = STATUS.get(r.u32(), "UNKNOWN")
    tag, count = r.opaque(), r.u32()
    if count > 1024:
        raise WireError(f"{count} results")
    ops, partial = [], None
    for _ in range(count):
        number = r.u32()
        name = names.get(number, f"OP{number}")
        at = r.pos
        code = r.u32()
        state = STATUS.get(code, f"STATUS{code}")
        if code == 0:
            tree = layout(results, name)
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
    shell.ops, shell.status, shell.status_at, shell.partial, shell.tag = ops, status, status_at, partial, tag
    return shell


def exchanges(capture, closed=frozenset()):
    """Pair every CALL with its REPLY on (direction, XID). Every frame must pair, in order, with nothing left over.

    `closed` names forechannel XIDs the recorder saw the server answer by closing the connection: such a CALL
    may end the capture with no REPLY, and its exchange keeps `reply = None`. Such a call must be the very last
    frame of the capture (nothing can follow on a closed connection) and must never be answered anywhere in it.
    `closed=True` allows any unanswered forechannel call (a tamper control rewriting a capture it has not
    matched to a manifest).

    A callback may arrive while a forechannel reply is pending, so the two directions pair independently."""
    pending, out = {}, []
    seen = frames(capture)
    for n, (base, data, back) in enumerate(seen):
        if len(data) < 8:
            raise WireError(f"frame of {len(data)} bytes at byte {base}")
        xid, kind = struct.unpack(">II", data[:8])
        if kind == 0:
            if (back, xid) in pending:
                raise WireError(f"XID {xid} called twice before its reply")
            request = decode_call(data, back)
            request.rpc["back"] = back
            slot = Exchange(xid, request, None, len(out), back)
            slot.frame = n
            pending[back, xid] = slot
            out.append(slot)
        elif kind == 1:
            slot = pending.pop((back, xid), None)
            if slot is None:
                raise WireError(f"reply XID {xid} answers no call")
            slot.reply = decode_reply(data, slot.request)
            slot.reply.base = base
            if slot.reply.status is not None:
                check_compound(slot.reply, slot.request, slot.index)
        else:
            raise WireError(f"frame at byte {base} is neither CALL nor REPLY")
    for (back, xid), slot in pending.items():
        if back or not (closed is True or xid in closed):
            raise WireError("capture ends between a call and its reply")
        if closed is not True and slot.frame != len(seen) - 1:
            raise WireError(f"XID {xid} is claimed closed but frames follow its call")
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
    illegal = ("CB_ILLEGAL", "OP_ILLEGAL") if request.rpc.get("back") else ("ILLEGAL", "OP_ILLEGAL")
    names = CB_OPS if request.rpc.get("back") else OPS
    for op, asked in zip(reply.ops, request.ops):
        if op.name == asked.name:
            continue
        # RFC 8881 §15.1.3.4: an opcode the server does not know is answered as OP_ILLEGAL, whatever number was sent.
        number = re.fullmatch(r"OP([0-9]+)", asked.name)
        if number and int(number[1]) not in names and (op.name, op.status) == illegal:
            continue
        raise WireError(f"exchange {index}: result {op.name} answers {asked.name}")


def outcome(message):
    """Normalised (operation, status) tuples of a reply, the shape two peers are compared in."""
    return tuple(f"{op.name}:{op.status}" for op in message.ops)
