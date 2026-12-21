//! Audit rows of verify/audit/remainder.md, recorded against Linux nfsd and GlideNFS (RFC 8881 §15.2,
//! §16.2.3, §18.45, §18.47, §12.1). Each step is one COMPOUND. The outcome each row requires lives in
//! verify/evidence/remainder.toml and is decided by verify/duvet/rowev.py from the capture, never here.
use super::commit_rows::lookup;
use super::evidence::{
    OP_PUTROOTFH, Recorder, Rows, Sent, exchange_id, open_session, ops, sequence, setup, then,
};
use super::*;
use std::path::Path;

mod callbacks;
mod cbsec;
mod clients;
mod conn;
mod courtesy;
#[cfg(all(test, feature = "krb5i"))]
mod principals;
mod reboot;
mod scratch;
mod sessions;
pub(crate) use callbacks::check as check_callbacks;
pub(crate) use callbacks::check_programs;
pub(crate) use cbsec::{
    Case as CallbackCase, check as check_callback_security,
    check_parameters as check_callback_parameters,
};
pub(crate) use clients::check as check_clients;
pub(crate) use conn::check as check_conn;
pub(crate) use courtesy::check as check_courtesy;
#[cfg(all(test, feature = "krb5i"))]
pub(crate) use principals::check as check_principals;
pub(crate) use reboot::{Kind as RebootKind, late as check_late_reclaim, many as check_reboot};

/// Opcode of the ILLEGAL operation (RFC 8881 §18.52), the one illegal opcode the decoder can name.
const OP_ILLEGAL: u32 = 10_044;
/// An opcode RFC 8881 §16.2.3 reserves ("Operation 2 is not defined").
const OP_RESERVED: u32 = 2;
/// A minor version this server does not implement.
const UNSUPPORTED_MINOR: u32 = 2;
const SECINFO_STYLE_CURRENT_FH: u32 = 0;
const SECINFO_STYLE_PARENT: u32 = 1;
const OP_GETFH: u32 = 10;
const OP_LOOKUPP: u32 = 16;
/// A value outside `secinfo_style4` (0 and 1 are defined).
const UNDEFINED_SECINFO_STYLE: u32 = 7;
/// 0xff and 0xfe never occur in UTF-8 (RFC 3629 §3).
const NOT_UTF8: &[u8] = &[0xff, 0xfe];
/// An `open_claim_type4` value outside RFC 8881 §18.16.1 (0 to 6 are defined).
const UNDEFINED_CLAIM_TYPE: u32 = 99;
/// A tag one byte over the 1,024 bytes GlideNFS accepts (RFC 8881 §16.2.3 leaves resources to the server).
const OVERSIZE_TAG: usize = 1025;
/// Exactly nine bytes: the row asserts the reply tag equals it (RFC 8881 §16.2.3).
const ECHO_TAG: &[u8] = b"rc09-echo";
const OP_READ: u32 = 25;
/// `SECINFO_NO_NAME` opcode (RFC 8881 §18.45).
const OP_SECINFO_NO_NAME: u32 = 52;
/// A slot per step that leaves the session's slot 0 sequence alone: a peer that does not consume a slot's
/// sequence ID for a decode failure cannot desynchronise a later step.
const SLOT_ARGS_CUT: u32 = 1;
const SLOT_TRAILING: u32 = 2;
const OP_GETATTR: u32 = 9;
const OP_OPEN: u32 = 18;
const OP_RECLAIM_COMPLETE: u32 = 58;
/// `OPEN4_SHARE_ACCESS_READ` and `OPEN4_SHARE_ACCESS_WANT_READ_DELEG` (RFC 8881 §18.16.1).
const SHARE_ACCESS_READ: u32 = 1;
const WANT_READ_DELEG: u32 = 0x100;
/// `open_claim_type4` CLAIM_PREVIOUS (§18.16.1), whose body is the `open_delegation_type4` held (none).
const CLAIM_PREVIOUS: u32 = 1;
/// CLAIM_FH (RFC 8881 §18.16.1).
const CLAIM_FH: u32 = 4;
/// `open_claim_type4` CLAIM_DELEGATE_PREV and CLAIM_DELEG_PREV_FH (§18.16.1).
const CLAIM_DELEGATE_PREV: u32 = 3;
const CLAIM_DELEG_PREV_FH: u32 = 6;
/// Attributes supported_attrs (0) and named_attr (7), as one bitmap word (§5.8.1.1, §5.8.1.8).
const SUPPORTED_AND_NAMED: u32 = 1 | 1 << 7;
/// Opcodes no minor version defines (§16.2.3): zero, one and the first value above RECLAIM_COMPLETE, and one
/// far above every defined operation. Operation 2 is reserved and has its own step.
const UNDEFINED_OPCODES: [(&str, u32); 4] = [
    ("illegal-op-0", 0),
    ("illegal-op-1", 1),
    ("illegal-op-59", 59),
    ("illegal-op-1000", 1000),
];
/// The ILLEGAL step whose row (IL06) allows the replier either answer.
const PRE_PARSE_STEP: &str = "illegal-op-59";
/// The fixture directory and file the in-session steps walk to (`v000/d000/data`).
const FIXTURE_PATH: [&str; 2] = ["v000", "d000"];
const FIXTURE_FILE: &str = "data";

const CB01: (&str, &[u64]) = ("CB01", &[1_456_370]);
const CB03: (&str, &[u64]) = ("CB03", &[1_460_735]);
const CB09: (&str, &[u64]) = ("CB09", &[1_496_100]);
const CB17: (&str, &[u64]) = ("CB17", &[1_496_701]);
const CB21: (&str, &[u64]) = ("CB21", &[1_493_136]);
const COUR1: (&str, &[u64]) = ("COUR1", &[424_811, 401_067]);
const COUR2: (&str, &[u64]) = ("COUR2", &[423_947, 407_334]);
const COUR3: (&str, &[u64]) = ("COUR3", &[423_947, 462_177]);
const COUR4: (&str, &[u64]) = ("COUR4", &[462_177]);
const COUR5: (&str, &[u64]) = ("COUR5", &[423_947, 462_177]);
const COUR6: (&str, &[u64]) = ("COUR6", &[423_947, 462_177]);
const COUR7: (&str, &[u64]) = ("COUR7", &[423_947, 462_177]);
pub(super) const REBT1: (&str, &[u64]) = ("REBT1", &[406_943, 412_950]);
const REBT2A: (&str, &[u64]) = ("REBT2a", &[406_788, 406_943, 412_950, 413_491]);
const REBT2B: (&str, &[u64]) = ("REBT2b", &[406_788, 406_943, 412_950, 413_491]);
const REBT2C: (&str, &[u64]) = ("REBT2c", &[406_788, 406_943, 412_950, 413_491]);
const REBT3A: (&str, &[u64]) = ("REBT3a", &[406_788, 406_943, 412_950, 413_491]);
const REBT3B: (&str, &[u64]) = ("REBT3b", &[406_788, 406_943, 412_950, 413_491]);
const REBT3C: (&str, &[u64]) = ("REBT3c", &[406_788, 406_943, 412_950, 413_491]);
const REBT4A: (&str, &[u64]) = ("REBT4a", &[406_943, 412_950, 413_491, 1_448_533, 1_452_021]);
const REBT4B: (&str, &[u64]) = ("REBT4b", &[406_943, 412_950, 413_491, 1_448_533, 1_452_021]);
const REBT4C: (&str, &[u64]) = ("REBT4c", &[406_943, 412_950, 413_491, 1_448_533, 1_452_021]);
const REBT5: (&str, &[u64]) = ("REBT5", &[419_259, 406_943]);
const DELEG5: (&str, &[u64]) = ("DELEG5", &[164_259]);
const DELEG6: (&str, &[u64]) = ("DELEG6", &[164_259]);
const DELEG7: (&str, &[u64]) = ("DELEG7", &[1_278_230, 164_259]);
const DSESS9002: (&str, &[u64]) = ("DSESS9002", &[106_021]);
#[cfg(all(test, feature = "krb5i"))]
const CSESS9: (&str, &[u64]) = ("CSESS9", &[1_346_950]);
#[cfg(all(test, feature = "krb5i"))]
const CSESS6: (&str, &[u64]) = ("CSESS6", &[1_346_950]);
#[cfg(all(test, feature = "krb5i"))]
const EID5A: (&str, &[u64]) = ("EID5a", &[1_322_045]);
#[cfg(all(test, feature = "krb5i"))]
const EID5C: (&str, &[u64]) = ("EID5c", &[1_322_045]);
#[cfg(all(test, feature = "krb5i"))]
const EID5E: (&str, &[u64]) = ("EID5e", &[1_320_412]);
#[cfg(all(test, feature = "krb5i"))]
const EID5G: (&str, &[u64]) = ("EID5g", &[1_320_412]);
#[cfg(all(test, feature = "krb5i"))]
const EID6A: (&str, &[u64]) = ("EID6a", &[1_325_037]);
#[cfg(all(test, feature = "krb5i"))]
const EID6C: (&str, &[u64]) = ("EID6c", &[1_325_037]);
#[cfg(all(test, feature = "krb5i"))]
const EID6E: (&str, &[u64]) = ("EID6e", &[1_325_536]);
#[cfg(all(test, feature = "krb5i"))]
const EID6G: (&str, &[u64]) = ("EID6g", &[1_325_949]);
const CSESS16: (&str, &[u64]) = ("CSESS16", &[1_339_658]);
const CSESS16A: (&str, &[u64]) = ("CSESS16a", &[1_339_658]);
const RC02: (&str, &[u64]) = ("RC02", &[1_069_319]);
const RC03: (&str, &[u64]) = ("RC03", &[1_081_913]);
const RC07: (&str, &[u64]) = ("RC07", &[1_083_114]);
const RC08: (&str, &[u64]) = ("RC08", &[1_082_588]);
const IL02: (&str, &[u64]) = ("IL02", &[924_619]);
const IL06: (&str, &[u64]) = ("IL06", &[924_776]);
const OA02: (&str, &[u64]) = ("OA02", &[280_329]);
const PN05: (&str, &[u64]) = ("PN05", &[278_225]);
const MS01: (&str, &[u64]) = ("MS01", &[278_225]);
const DG02: (&str, &[u64]) = ("DG02", &[1_194_362]);
const PN03: (&str, &[u64]) = ("PN03", &[827_264]);
const RC10: (&str, &[u64]) = ("RC10", &[1_091_678]);
const RC04: (&str, &[u64]) = ("RC04", &[1_083_015]);
const IL01: (&str, &[u64]) = ("IL01", &[1_455_172]);
const IL03: (&str, &[u64]) = ("IL03", &[1_083_325]);
const IL04: (&str, &[u64]) = ("IL04", &[918_792]);
const SN02: (&str, &[u64]) = ("SN02", &[1_418_267]);
const SN01: (&str, &[u64]) = ("SN01", &[1_417_234]);
const SN04: (&str, &[u64]) = ("SN04", &[1_418_389]);
const SN06: (&str, &[u64]) = ("SN06", &[912_632]);
const OA01: (&str, &[u64]) = ("OA01", &[918_792]);
const SS01: (&str, &[u64]) = ("SS01", &[1_433_641]);
const SS02: (&str, &[u64]) = ("SS02", &[1_433_716]);
const DG04: (&str, &[u64]) = ("DG04", &[918_792]);
const DG06: (&str, &[u64]) = ("DG06", &[918_792]);
const DG08: (&str, &[u64]) = ("DG08", &[918_792]);
const DG10: (&str, &[u64]) = ("DG10", &[918_792]);
const DG15: (&str, &[u64]) = ("DG15", &[912_632]);
const PN06: (&str, &[u64]) = ("PN06", &[805_146]);
const PN07: (&str, &[u64]) = ("PN07", &[805_146]);
const PN08: (&str, &[u64]) = ("PN08", &[805_146]);
const PN09: (&str, &[u64]) = ("PN09", &[805_146]);
const PN10: (&str, &[u64]) = ("PN10", &[805_146]);
const RC05: (&str, &[u64]) = ("RC05", &[1_082_079]);
const RC06: (&str, &[u64]) = ("RC06", &[1_080_660]);
const RC09: (&str, &[u64]) = ("RC09", &[1_083_831]);
const RC12: (&str, &[u64]) = ("RC12", &[1_081_163, 912_632]);
const RC13: (&str, &[u64]) = ("RC13", &[1_081_163, 912_632]);
const RC14: (&str, &[u64]) = ("RC14", &[1_080_660]);
const RC15: (&str, &[u64]) = ("RC15", &[1_080_824, 1_081_163]);
const RC18: (&str, &[u64]) = ("RC18", &[1_090_288]);
const SN03: (&str, &[u64]) = ("SN03", &[1_417_368]);
const SN05: (&str, &[u64]) = ("SN05", &[922_312]);
const SN08: (&str, &[u64]) = ("SN08", &[922_006]);
const DG03: (&str, &[u64]) = ("DG03", &[1_136_230]);
const PN02: (&str, &[u64]) = ("PN02", &[862_025]);
const RS03: (&str, &[u64]) = ("RS03", &[1_333_918, 1_334_626]);
const RS04: (&str, &[u64]) = ("RS04", &[1_335_795]);
const RS05: (&str, &[u64]) = ("RS05", &[1_336_459, 1_336_649]);
const BLOCK1: (&str, &[u64]) = ("BLOCK1", &[827_264]);
const BLOCK2: (&str, &[u64]) = ("BLOCK2", &[827_264]);
const BLOCK3: (&str, &[u64]) = ("BLOCK3", &[827_264]);
const BLOCK4: (&str, &[u64]) = ("BLOCK4", &[827_264]);
const FFGDI1: (&str, &[u64]) = ("FFGDI1", &[827_264]);
const FFLA1: (&str, &[u64]) = ("FFLA1", &[827_264]);
const FFLG2: (&str, &[u64]) = ("FFLG2", &[827_264]);
const FFLOR1: (&str, &[u64]) = ("FFLOR1", &[827_264]);
const FFLOR100: (&str, &[u64]) = ("FFLOR100", &[827_264]);
const FFLS1: (&str, &[u64]) = ("FFLS1", &[827_264]);
const FFST1: (&str, &[u64]) = ("FFST1", &[827_264]);
const CSID7: (&str, &[u64]) = ("CSID7", &[827_264]);
const ALLOC1: (&str, &[u64]) = ("ALLOC1", &[1_081_913]);
const ALLOC2: (&str, &[u64]) = ("ALLOC2", &[1_081_913]);
const ALLOC3: (&str, &[u64]) = ("ALLOC3", &[1_081_913]);
const COPY5: (&str, &[u64]) = ("COPY5", &[1_081_913]);
const FFLS2: (&str, &[u64]) = ("FFLS2", &[1_081_913]);
const FFLS3: (&str, &[u64]) = ("FFLS3", &[1_081_913]);
const FFLS4: (&str, &[u64]) = ("FFLS4", &[1_081_913]);
const XATT1: (&str, &[u64]) = ("XATT1", &[1_081_913]);
const XATT2: (&str, &[u64]) = ("XATT2", &[1_081_913]);
const XATT3: (&str, &[u64]) = ("XATT3", &[1_081_913]);
const XATT4: (&str, &[u64]) = ("XATT4", &[1_081_913]);
const XATT5: (&str, &[u64]) = ("XATT5", &[1_081_913]);
const XATT6: (&str, &[u64]) = ("XATT6", &[1_081_913]);
const XATT7: (&str, &[u64]) = ("XATT7", &[1_081_913]);
const XATT8: (&str, &[u64]) = ("XATT8", &[1_081_913]);
const XATT9: (&str, &[u64]) = ("XATT9", &[1_081_913]);
const XATT10: (&str, &[u64]) = ("XATT10", &[1_081_913]);
const XATT11: (&str, &[u64]) = ("XATT11", &[1_081_913]);
const COMP1: (&str, &[u64]) = ("COMP1", &[1_080_660]);
const COMP2: (&str, &[u64]) = ("COMP2", &[1_083_831]);
const COMP3: (&str, &[u64]) = ("COMP3", &[1_091_678]);
const COMP4A: (&str, &[u64]) = ("COMP4a", &[1_081_913]);
const COMP4B: (&str, &[u64]) = ("COMP4b", &[1_083_015]);
const COMP5: (&str, &[u64]) = ("COMP5", &[1_083_114]);
const SECNN1: (&str, &[u64]) = ("SECNN1", &[1_417_234]);
const SECNN2: (&str, &[u64]) = ("SECNN2", &[1_418_389]);
const SECNN3: (&str, &[u64]) = ("SECNN3", &[1_418_267]);
const SECNN4: (&str, &[u64]) = ("SECNN4", &[1_417_368]);
const GETDINFO1: (&str, &[u64]) = ("GETDINFO1", &[805_146]);
const GETDLIST1: (&str, &[u64]) = ("GETDLIST1", &[805_146]);
const GETLAYOUT1: (&str, &[u64]) = ("GETLAYOUT1", &[805_146]);
const GETLAYOUT100: (&str, &[u64]) = ("GETLAYOUT100", &[805_146]);
const LAYOUTCOMMIT1: (&str, &[u64]) = ("LAYOUTCOMMIT1", &[805_146]);
const LAYOUTRET1: (&str, &[u64]) = ("LAYOUTRET1", &[805_146]);
const LAYOUTRET2: (&str, &[u64]) = ("LAYOUTRET2", &[805_146]);
const LAYOUTRET3: (&str, &[u64]) = ("LAYOUTRET3", &[805_146]);

/// Rows of the pynfs tests that need minor version 2 (RFC 8881 §16.2.3): each stops at its EXCHANGE_ID.
const MINOR2_ROWS: [(&str, &[u64]); 18] = [
    ALLOC1, ALLOC2, ALLOC3, COPY5, FFLS2, FFLS3, FFLS4, XATT1, XATT2, XATT3, XATT4, XATT5, XATT6,
    XATT7, XATT8, XATT9, XATT10, XATT11,
];
const EID1: (&str, &[u64]) = ("EID1", &[827_264]);
const EID1B: (&str, &[u64]) = ("EID1b", &[827_264]);
const EID2: (&str, &[u64]) = ("EID2", &[1_314_094]);
const CSESS17: (&str, &[u64]) = ("CSESS17", &[1_332_793]);
const EID4: (&str, &[u64]) = ("EID4", &[1_297_514]);
const EID7: (&str, &[u64]) = ("EID7", &[1_297_514]);
const CSESS23: (&str, &[u64]) = ("CSESS23", &[1_328_173]);
const CSESS3: (&str, &[u64]) = ("CSESS3", &[945_663]);
const CSESS25: (&str, &[u64]) = ("CSESS25", &[1_333_985]);
const DESCID7: (&str, &[u64]) = ("DESCID7", &[1_446_236]);
const DESCID3: (&str, &[u64]) = ("DESCID3", &[945_663]);
const DSESS9004: (&str, &[u64]) = ("DSESS9004", &[1_352_581]);
const SEQ2: (&str, &[u64]) = ("SEQ2", &[1_420_612]);
const RNM15: (&str, &[u64]) = ("RNM15", &[1_240_991]);
const RNM1R: (&str, &[u64]) = ("RNM1r", &[1_240_684]);
const RNM1D: (&str, &[u64]) = ("RNM1d", &[1_240_684]);
const RNM1A: (&str, &[u64]) = ("RNM1a", &[1_240_684]);
const RNM13: (&str, &[u64]) = ("RNM13", &[1_240_991]);
const RNM18: (&str, &[u64]) = ("RNM18", &[1_241_742]);
const RNM19: (&str, &[u64]) = ("RNM19", &[1_241_742]);
const RNM20: (&str, &[u64]) = ("RNM20", &[1_241_742]);
const RNM16: (&str, &[u64]) = ("RNM16", &[1_241_582]);
const RNM17: (&str, &[u64]) = ("RNM17", &[1_241_582]);
const RNM14: (&str, &[u64]) = ("RNM14", &[1_241_582]);
const RNM12: (&str, &[u64]) = ("RNM12", &[1_241_582]);
const RNM5: (&str, &[u64]) = ("RNM5", &[928_231]);
const RNM6: (&str, &[u64]) = ("RNM6", &[1_242_492]);
const RNM7: (&str, &[u64]) = ("RNM7", &[1_242_492]);
const RNM10: (&str, &[u64]) = ("RNM10", &[932_800]);
const RNM11: (&str, &[u64]) = ("RNM11", &[932_800]);
const RNM2R: (&str, &[u64]) = ("RNM2r", &[922_312]);
const RNM3R: (&str, &[u64]) = ("RNM3r", &[922_312]);
const RNM4: (&str, &[u64]) = ("RNM4", &[922_006]);
const OPEN1: (&str, &[u64]) = ("OPEN1", &[1_185_345]);
const OPEN2: (&str, &[u64]) = ("OPEN2", &[1_185_345]);
const OPEN30: (&str, &[u64]) = ("OPEN30", &[1_269_006]);
const OPEN31: (&str, &[u64]) = ("OPEN31", &[387_332]);
const CSID1: (&str, &[u64]) = ("CSID1", &[387_959]);
const CSID3: (&str, &[u64]) = ("CSID3", &[387_959]);
const CSID6: (&str, &[u64]) = ("CSID6", &[388_457]);
const PUTFH1R: (&str, &[u64]) = ("PUTFH1r", &[1_215_593]);
const PUTFH1D: (&str, &[u64]) = ("PUTFH1d", &[1_215_593]);
const PUTFH2: (&str, &[u64]) = ("PUTFH2", &[920_192]);
const LKPP1D: (&str, &[u64]) = ("LKPP1d", &[1_164_186]);
const LKPP2: (&str, &[u64]) = ("LKPP2", &[1_164_378]);
const LKPP1R: (&str, &[u64]) = ("LKPP1r", &[1_164_668]);
const LKPP3: (&str, &[u64]) = ("LKPP3", &[922_006]);
const SEQ1: (&str, &[u64]) = ("SEQ1", &[1_421_515]);
const SEQ9A: (&str, &[u64]) = ("SEQ9a", &[123_671]);
const SEQ13: (&str, &[u64]) = ("SEQ13", &[124_254]);
const SEQ8: (&str, &[u64]) = ("SEQ8", &[942_163]);
const SEQ7: (&str, &[u64]) = ("SEQ7", &[1_335_996]);
const SEQ5: (&str, &[u64]) = ("SEQ5", &[942_021]);

// r4 consts begin
const EID5B: (&str, &[u64]) = ("EID5b", &[1_322_045]);
const EID5D: (&str, &[u64]) = ("EID5d", &[1_322_045]);
const EID5F: (&str, &[u64]) = ("EID5f", &[1_323_602, 1_323_912]);
const EID5H: (&str, &[u64]) = ("EID5h", &[1_319_063]);
const EID6: (&str, &[u64]) = ("EID6", &[1_324_977]);
const EID6B: (&str, &[u64]) = ("EID6b", &[1_324_977]);
const EID6D: (&str, &[u64]) = ("EID6d", &[1_324_977]);
const EID6F: (&str, &[u64]) = ("EID6f", &[1_325_224]);
const EID6H: (&str, &[u64]) = ("EID6h", &[1_324_468]);
const EID3: (&str, &[u64]) = ("EID3", &[1_287_300, 912_632]);
const EID8: (&str, &[u64]) = ("EID8", &[1_290_380]);
const CSESS1: (&str, &[u64]) = ("CSESS1", &[1_327_647]);
const CSESS24: (&str, &[u64]) = ("CSESS24", &[1_329_105]);
const CSESS2: (&str, &[u64]) = ("CSESS2", &[1_327_736]);
const CSESS2B: (&str, &[u64]) = ("CSESS2b", &[1_327_846]);
const CSESS4: (&str, &[u64]) = ("CSESS4", &[1_343_597, 1_344_325]);
const CSESS5: (&str, &[u64]) = ("CSESS5", &[1_344_322]);
const CSESS5A: (&str, &[u64]) = ("CSESS5a", &[1_342_491, 1_344_322]);
const CSESS5B: (&str, &[u64]) = ("CSESS5b", &[1_342_491, 1_344_322]);
const CSESS7: (&str, &[u64]) = ("CSESS7", &[1_344_519]);
const CSESS8: (&str, &[u64]) = ("CSESS8", &[1_344_519]);
const CSESS18: (&str, &[u64]) = ("CSESS18", &[1_336_649]);
const CSESS19: (&str, &[u64]) = ("CSESS19", &[1_336_649]);
const CSESS26: (&str, &[u64]) = ("CSESS26", &[148_720]);
const CSESS27: (&str, &[u64]) = ("CSESS27", &[149_379]);
const DESCID1: (&str, &[u64]) = ("DESCID1", &[1_445_684]);
const DESCID2: (&str, &[u64]) = ("DESCID2", &[1_445_965]);
const DESCID4: (&str, &[u64]) = ("DESCID4", &[945_663]);
const DESCID5: (&str, &[u64]) = ("DESCID5", &[1_446_146]);
const DESCID6: (&str, &[u64]) = ("DESCID6", &[1_445_740]);
const DESCID8: (&str, &[u64]) = ("DESCID8", &[945_663]);
const RECC1: (&str, &[u64]) = ("RECC1", &[1_448_359, 1_447_753]);
const RECC2: (&str, &[u64]) = ("RECC2", &[1_448_533]);
const RECC3: (&str, &[u64]) = ("RECC3", &[1_448_883]);
const RECC4: (&str, &[u64]) = ("RECC4", &[936_110]);
const SEQ11: (&str, &[u64]) = ("SEQ11", &[1_420_814]);
const SEQ12: (&str, &[u64]) = ("SEQ12", &[1_421_515]);
const SEQ9C: (&str, &[u64]) = ("SEQ9c", &[123_671]);
const SEQ9E: (&str, &[u64]) = ("SEQ9e", &[123_671]);
const SEQ9F: (&str, &[u64]) = ("SEQ9f", &[123_671]);
const PUTFH1F: (&str, &[u64]) = ("PUTFH1f", &[1_215_593]);
const LKPP1F: (&str, &[u64]) = ("LKPP1f", &[1_164_668]);
const RNM2F: (&str, &[u64]) = ("RNM2f", &[922_312]);
const RNM3F: (&str, &[u64]) = ("RNM3f", &[922_312]);
const PUTFH1S: (&str, &[u64]) = ("PUTFH1s", &[1_215_593]);
const LKPP1S: (&str, &[u64]) = ("LKPP1s", &[1_164_668]);
const RNM2S: (&str, &[u64]) = ("RNM2s", &[922_312]);
const RNM3S: (&str, &[u64]) = ("RNM3s", &[922_312]);
const PUTFH1A: (&str, &[u64]) = ("PUTFH1a", &[1_215_593]);
const LKPP1A: (&str, &[u64]) = ("LKPP1a", &[1_164_668]);
const RNM2A: (&str, &[u64]) = ("RNM2a", &[922_312]);
const RNM3A: (&str, &[u64]) = ("RNM3a", &[922_312]);
const RNM1F: (&str, &[u64]) = ("RNM1f", &[1_240_684]);
const RNM1S: (&str, &[u64]) = ("RNM1s", &[1_240_684]);
const OPEN6: (&str, &[u64]) = ("OPEN6", &[1_180_382]);
const OPEN7: (&str, &[u64]) = ("OPEN7", &[1_171_233]);
const OPEN8: (&str, &[u64]) = ("OPEN8", &[465_798]);
const CSID2: (&str, &[u64]) = ("CSID2", &[1_086_951]);
const CSID4: (&str, &[u64]) = ("CSID4", &[1_353_947]);
const CSID5: (&str, &[u64]) = ("CSID5", &[389_441]);
const CSID8: (&str, &[u64]) = ("CSID8", &[387_959]);
const CSID9: (&str, &[u64]) = ("CSID9", &[387_959]);
const CSID10: (&str, &[u64]) = ("CSID10", &[1_087_718]);
const RNM21: (&str, &[u64]) = ("RNM21", &[927_791]);
const SEQ9B: (&str, &[u64]) = ("SEQ9b", &[123_671]);
const SEQ9D: (&str, &[u64]) = ("SEQ9d", &[123_671]);
const SEQ10B: (&str, &[u64]) = ("SEQ10b", &[123_671]);
const SEC1: (&str, &[u64]) = ("SEC1", &[1_251_242]);
const SEC2: (&str, &[u64]) = ("SEC2", &[1_252_884]);
const VF1R: (&str, &[u64]) = ("VF1r", &[1_265_117]);
const SEQ4: (&str, &[u64]) = ("SEQ4", &[99_287]);
const TRUNK1: (&str, &[u64]) = ("TRUNK1", &[93_523]);
const TRUNK2: (&str, &[u64]) = ("TRUNK2", &[93_523, 1_351_021]);
const DELEG4: (&str, &[u64]) = ("DELEG4", &[1_194_362]);
const DELEG9: (&str, &[u64]) = ("DELEG9", &[1_194_362]);
const CSESS20: (&str, &[u64]) = ("CSESS20", &[1_336_917]);
const CSESS21: (&str, &[u64]) = ("CSESS21", &[1_336_917]);
// r4 consts end

/// One session slot and its next sequence ID; every in-session step advances it.
struct Slot {
    session: Id,
    slot: u32,
    next: u32,
}

impl Slot {
    /// `SEQUENCE` followed by `body`, `body_ops` operations long; returns what was sent and received.
    fn call(
        &mut self,
        rec: &mut Recorder<'_>,
        name: &'static str,
        rows: Rows<'_>,
        body: (&Call, u32),
    ) -> Result<Sent> {
        self.call_caching(rec, name, rows, (body, false))
    }

    /// `call` with `sa_cachethis` set to `cache`: the reply is kept for a retransmission (RFC 8881 §2.10.6.1.3).
    fn call_caching(
        &mut self,
        rec: &mut Recorder<'_>,
        name: &'static str,
        rows: Rows<'_>,
        ((body, body_ops), cache): ((&Call, u32), bool),
    ) -> Result<Sent> {
        let call = then(sequence(&self.session, self.next, self.slot, cache), body);
        self.next += 1;
        rec.call(name, rows, 1 + body_ops, &call)
    }

    fn step(
        &mut self,
        rec: &mut Recorder<'_>,
        name: &'static str,
        rows: Rows<'_>,
        body: (&Call, u32),
    ) -> Result<()> {
        self.call(rec, name, rows, body).map(|_| ())
    }

    /// Like `step`, in a COMPOUND carrying `tag`.
    fn tagged(
        &mut self,
        rec: &mut Recorder<'_>,
        (name, rows, tag): (&'static str, Rows<'_>, &[u8]),
        (body, body_ops): (&Call, u32),
    ) -> Result<()> {
        let call = then(sequence(&self.session, self.next, self.slot, false), body);
        self.next += 1;
        rec.call_header(name, rows, (1, tag, 1 + body_ops), &call)
            .map(|_| ())
    }
}

fn stateid_zero() -> [u8; 16] {
    [0; 16]
}

pub(crate) fn check(
    (mut stream, mut capture): (TcpStream, std::fs::File),
    nonce: u64,
    peer: Peer,
    build: &str,
    dir: &Path,
) -> Result<()> {
    let mut rec = Recorder::new((&mut stream, &mut capture), "remainder", peer, build);
    // RFC 8881 §16.1: NULL, procedure 0, takes and returns nothing. AUTH_NONE credential and verifier.
    let mut null = Call::default();
    null.words(&[0, 0, 2, 100_003, 4, 0, 0, 0, 0, 0]);
    rec.raw("null", &[RC02], null.0)?;
    // RFC 8881 §16.2.3: a minor version the server does not support is answered before anything else.
    rec.call_header(
        "minor-mismatch",
        &[RC03, COMP4A],
        (UNSUPPORTED_MINOR, b"", 1),
        &ops(&[OP_PUTROOTFH]),
    )?;
    // The same refusal for the EXCHANGE_ID of a minor version 2 test (rows of the v4.2 pynfs tests).
    rec.call_header(
        "minor2-exchange-id",
        &MINOR2_ROWS,
        (UNSUPPORTED_MINOR, b"", 1),
        &exchange_id(nonce)?,
    )?;
    rec.call_header("minor0-op2", &[RC08], (0, b"", 1), &ops(&[OP_RESERVED]))?;
    rec.call_header(
        "minor-mismatch-op2",
        &[RC04, RC08, COMP4B],
        (UNSUPPORTED_MINOR, b"", 1),
        &ops(&[OP_RESERVED]),
    )?;
    // RFC 8881 §16.2.3 Table 15: a tag that is not UTF-8 is answered INVAL.
    rec.call_header(
        "tag-not-utf8",
        &[RC10, COMP3],
        (1, NOT_UTF8, 1),
        &ops(&[OP_PUTROOTFH]),
    )?;
    // RFC 8881 §16.2.3: an empty argarray executes nothing (RC14); a tag beyond what the server accepts
    // is refused as an RPC XDR decode error (RC15).
    rec.call_header("empty-compound", &[RC14, COMP1], (1, b"", 0), &ops(&[]))?;
    rec.call_header(
        "tag-too-long",
        &[RC15],
        (1, &[b't'; OVERSIZE_TAG], 1),
        &ops(&[OP_PUTROOTFH]),
    )?;
    // ILLEGAL as the first operation: the opcode is decoded before the session rules apply.
    rec.call("illegal-no-session", &[IL03], 1, &ops(&[OP_ILLEGAL]))?;
    // SET_SSV without a SEQUENCE in front of it.
    let mut ssv = ops(&[54]);
    ssv.opaque(&[0; 8])?;
    ssv.opaque(&[0; 8])?;
    rec.call("set-ssv-no-sequence", &[SS01], 1, &ssv)?;

    let (client, first) = setup(
        &mut rec,
        nonce,
        &[
            PN03, PN02, BLOCK1, BLOCK2, BLOCK3, BLOCK4, FFGDI1, FFLA1, FFLG2, FFLOR1, FFLOR100,
            FFLS1, FFST1, CSID7, EID1, EID1B, EID2,
        ],
    )?;
    sessions::before_session(&mut rec, (nonce, client, first))?;
    let session = open_session(&mut rec, client, first, &[RS03, RS04, RS05, CSESS17])?;
    let mut slot = Slot {
        session,
        slot: 0,
        next: 1,
    };

    slot.step(
        &mut rec,
        "illegal-in-session",
        &[IL01],
        (&ops(&[OP_ILLEGAL]), 1),
    )?;
    // Operations of NFSv4.0 that RFC 8881 §8.8 and §15.2 forbid in minor version 1.
    let mut renew = ops(&[30]);
    renew.quad(client);
    slot.step(&mut rec, "mni-renew", &[IL04], (&renew, 1))?;
    let setclientid = ops(&[35, 0, 0, 4, 0x7465_7374, 0, 0, 0, 0]);
    slot.step(&mut rec, "mni-setclientid", &[IL04], (&setclientid, 1))?;
    slot.step(
        &mut rec,
        "mni-setclientid-confirm",
        &[IL04],
        (&ops(&[36, 0, 0, 0, 0]), 1),
    )?;
    slot.step(
        &mut rec,
        "mni-release-lockowner",
        &[IL04],
        (&ops(&[39, 0, 0, 4, 0x7465_7374]), 1),
    )?;

    // RFC 8881 §16.2.3: the reply tag repeats the request tag (RC09), the COMPOUND status is the last
    // result's (RC05) and nothing runs after the first failure (RC06).
    slot.tagged(
        &mut rec,
        ("tag-echo", &[RC09, COMP2], ECHO_TAG),
        (&root(), 1),
    )?;
    let absent = then(walk(&["rc06-absent"])?, &ops(&[OP_GETFH]));
    slot.step(&mut rec, "stop-after-failure", &[RC05, RC06], (&absent, 3))?;
    let present = then(root(), &ops(&[OP_GETFH]));
    slot.step(&mut rec, "compound-all-ok", &[RC05, RC06], (&present, 2))?;

    // SECINFO_NO_NAME (§18.45.3) and OPENATTR (§18.17.3).
    let secinfo = |style| then(root(), &ops(&[OP_SECINFO_NO_NAME, style]));
    slot.step(
        &mut rec,
        "secinfo-parent-of-root",
        &[SN02, SECNN3],
        (&secinfo(SECINFO_STYLE_PARENT), 2),
    )?;
    // RFC 8881 §18.45.3: on success the current filehandle is consumed.
    let consumed = then(secinfo(SECINFO_STYLE_CURRENT_FH), &ops(&[OP_GETFH]));
    slot.step(
        &mut rec,
        "secinfo-consumes-fh",
        &[SN01, SN04, SECNN1, SECNN2],
        (&consumed, 3),
    )?;
    // PARENT of the export root `v000` is the pseudo-root (SN03); of a regular file it is NOTDIR (SN05);
    // with no current filehandle it is NOFILEHANDLE (SN08).
    let parent = ops(&[OP_SECINFO_NO_NAME, SECINFO_STYLE_PARENT]);
    slot.step(
        &mut rec,
        "secinfo-parent-of-export-root",
        &[SN03, SECNN4],
        (&then(walk(&["v000"])?, &parent), 3),
    )?;
    let file = ["v000", "d000", "data"];
    slot.step(
        &mut rec,
        "secinfo-parent-of-file",
        &[SN05],
        (&then(walk(&file)?, &parent), 5),
    )?;
    slot.step(
        &mut rec,
        "secinfo-no-filehandle",
        &[SN08],
        (&ops(&[OP_SECINFO_NO_NAME, SECINFO_STYLE_CURRENT_FH]), 1),
    )?;
    // RFC 8881 §16.2.3.1.2 Figure 6: READ with stateid (1, 0) after an operation that returned no stateid.
    let mut read = then(walk(&file)?, &ops(&[OP_READ, 1, 0, 0, 0]));
    read.words(&[0, 0, 1024]);
    slot.step(&mut rec, "read-current-stateid-unset", &[RC18], (&read, 5))?;
    slot.step(
        &mut rec,
        "secinfo-bad-style",
        &[SN06],
        (&secinfo(UNDEFINED_SECINFO_STYLE), 2),
    )?;
    slot.step(
        &mut rec,
        "openattr",
        &[OA01],
        (&then(root(), &ops(&[19, 0])), 2),
    )?;
    // SET_SSV on a client ID that did not ask for SP4_SSV.
    slot.step(&mut rec, "set-ssv-sp4-none", &[SS02], (&ssv, 1))?;

    // Optional delegation operations (§15.2: NOTSUPP; §18.5, §18.6, §18.39, §18.49).
    slot.step(&mut rec, "delegpurge", &[DG04, DG03], (&ops(&[7, 0, 0]), 1))?;
    let mut delegreturn = then(root(), &ops(&[8]));
    delegreturn.0.extend_from_slice(&stateid_zero());
    slot.step(&mut rec, "delegreturn", &[DG06], (&delegreturn, 2))?;
    slot.step(
        &mut rec,
        "get-dir-delegation",
        &[DG08],
        (&then(root(), &ops(&[46, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])), 2),
    )?;
    slot.step(
        &mut rec,
        "want-delegation",
        &[DG10],
        (&ops(&[56, 0x100, 4]), 1),
    )?;
    // OPEN with a claim type outside the XDR enum.
    let mut open = ops(&[18, 0, 1, 0]);
    open.quad(client);
    open.opaque(b"remainder")?;
    open.words(&[0, UNDEFINED_CLAIM_TYPE]);
    slot.step(
        &mut rec,
        "open-undefined-claim",
        &[DG15],
        (&then(root(), &open), 2),
    )?;

    // pNFS operations on a server that answered NON_PNFS (§12.1); each is followed by PUTROOTFH to show
    // the COMPOUND stops at the refusal.
    let pnfs = |body: Call| then(then(root(), &body), &root());
    slot.step(
        &mut rec,
        "getdeviceinfo",
        &[PN06, GETDINFO1],
        (&pnfs(ops(&[47, 0, 0, 0, 0, 1, 4096, 0])), 3),
    )?;
    slot.step(
        &mut rec,
        "getdevicelist",
        &[PN07, GETDLIST1],
        (&pnfs(ops(&[48, 1, 1, 0, 0, 0, 0])), 3),
    )?;
    let mut commit = ops(&[49, 0, 0, 0, 4096, 0]);
    commit.0.extend_from_slice(&stateid_zero());
    commit.words(&[0, 0, 1, 0]);
    slot.step(
        &mut rec,
        "layoutcommit",
        &[PN08, LAYOUTCOMMIT1],
        (&pnfs(commit), 3),
    )?;
    let mut get = ops(&[50, 0, 1, 1, 0, 0, 0, 4096, 0, 4096]);
    get.0.extend_from_slice(&stateid_zero());
    get.words(&[4096]);
    slot.step(
        &mut rec,
        "layoutget",
        &[PN09, GETLAYOUT1, GETLAYOUT100],
        (&pnfs(get), 3),
    )?;
    slot.step(
        &mut rec,
        "layoutreturn",
        &[PN10, LAYOUTRET1, LAYOUTRET2, LAYOUTRET3],
        (&pnfs(ops(&[51, 0, 1, 3, 3])), 3),
    )?;

    // Operation codes below ACCESS and above the last operation are answered OP_ILLEGAL (§16.2.3, §15.1.3.4).
    for (name, opcode) in UNDEFINED_OPCODES {
        let pre_parse: Rows<'_> = if name == PRE_PARSE_STEP {
            &[RC07, IL02, IL06, COMP5]
        } else {
            &[RC07, IL02, COMP5]
        };
        slot.step(&mut rec, name, pre_parse, (&ops(&[opcode]), 1))?;
    }
    slot.step(
        &mut rec,
        "illegal-op-2",
        &[RC08, IL02],
        (&ops(&[OP_RESERVED]), 1),
    )?;

    // Attributes of the root: supported_attrs and named_attr (§5.8.1.1, §5.8.1.8).
    let attributes = then(root(), &ops(&[OP_GETATTR, 1, SUPPORTED_AND_NAMED]));
    slot.step(
        &mut rec,
        "getattr-supported",
        &[OA02, PN05, MS01],
        (&attributes, 2),
    )?;

    // Delegation requests and claims (§18.16.1, §18.5.3).
    slot.step(
        &mut rec,
        "reclaim-complete",
        &[],
        (&ops(&[OP_RECLAIM_COMPLETE, 0]), 1),
    )?;
    let owner = |tag: &str| format!("remainder-{tag}");
    let want = then(
        directory_handle()?,
        &open_call(
            client,
            SHARE_ACCESS_READ | WANT_READ_DELEG,
            owner("want").as_bytes(),
            Claim::Null(FIXTURE_FILE),
        )?,
    );
    slot.step(&mut rec, "open-want-delegation", &[DG02], (&want, 4))?;
    let previous = then(
        directory_handle()?,
        &open_call(
            client,
            SHARE_ACCESS_READ,
            owner("prev").as_bytes(),
            Claim::DelegatePrev(FIXTURE_FILE),
        )?,
    );
    slot.step(
        &mut rec,
        "open-claim-delegate-prev",
        &[DG03],
        (&previous, 4),
    )?;
    let previous_fh = then(
        file_handle()?,
        &open_call(
            client,
            SHARE_ACCESS_READ,
            owner("prev-fh").as_bytes(),
            Claim::DelegPrevFh,
        )?,
    );
    slot.step(
        &mut rec,
        "open-claim-deleg-prev-fh",
        &[DG03],
        (&previous_fh, 5),
    )?;
    // LOOKUPP (RFC 8881 §18.14.3): the parent of a directory, of the root, of a file, and with no handle.
    let lookupp = ops(&[OP_LOOKUPP]);
    let parent_of = |path: Call| then(then(path, &lookupp), &ops(&[OP_GETFH]));
    slot.step(
        &mut rec,
        "r3-lookupp-dir",
        &[LKPP1D],
        (&parent_of(directory_handle()?), 5),
    )?;
    slot.step(
        &mut rec,
        "r3-lookupp-root",
        &[LKPP2],
        (&then(root(), &lookupp), 2),
    )?;
    slot.step(
        &mut rec,
        "r3-lookupp-file",
        &[LKPP1R],
        (&then(file_handle()?, &lookupp), 5),
    )?;
    slot.step(&mut rec, "r3-lookupp-nofh", &[LKPP3], (&lookupp, 1))?;
    // PUTFH of three bytes is not a filehandle (RFC 8881 §15.1.2.1).
    let mut bad = Call::default();
    bad.putfh(b"abc")?;
    slot.step(&mut rec, "r3-putfh-bad", &[PUTFH2], (&bad, 1))?;
    sessions::in_session(&mut rec, &mut slot)?;
    sessions::slots(&mut rec, &session)?;
    scratch::run(&mut rec, &mut slot, client)?;
    // Decode failures last: each uses its own slot, so a peer that answers without consuming a sequence ID
    // cannot disturb the steps above. RFC 8881 §15.1.1.1: an operation whose arguments end early answers
    // BADXDR (RC12); bytes after the last operation are that operation's arguments not matching (RC13).
    let mut cut = Slot {
        session,
        slot: SLOT_ARGS_CUT,
        next: 1,
    };
    let mut short = then(root(), &ops(&[OP_READ]));
    short.words(&[1, 0, 0, 0]);
    cut.step(&mut rec, "args-cut-short", &[RC12], (&short, 2))?;
    let mut trailing = Slot {
        session,
        slot: SLOT_TRAILING,
        next: 1,
    };
    let extra = ops(&[OP_PUTROOTFH, OP_GETFH, 0]);
    trailing.step(&mut rec, "trailing-bytes", &[RC13], (&extra, 2))?;
    rec.finish(dir)
}

/// PUTROOTFH then one LOOKUP per name: the fixture's `v000` is an export root, `v000/d000/data` a regular file.
fn walk(names: &[&str]) -> Result<Call> {
    names.iter().try_fold(root(), |path, name| -> Result<Call> {
        Ok(then(path, &lookup(name)?))
    })
}

/// OPEN of `file` by `owner` without create (RFC 8881 §18.16.1).
enum Claim<'a> {
    Null(&'a str),
    Previous,
    DelegatePrev(&'a str),
    DelegPrevFh,
    Fh,
}

fn open_call(client: u64, access: u32, owner: &[u8], claim: Claim<'_>) -> Result<Call> {
    let mut call = ops(&[OP_OPEN, 0, access, 0]);
    call.quad(client);
    call.opaque(owner)?;
    call.words(&[0]); // OPEN4_NOCREATE
    match claim {
        Claim::Null(file) => {
            call.words(&[0]);
            call.opaque(file.as_bytes())?;
        }
        Claim::Previous => call.words(&[CLAIM_PREVIOUS, 0]),
        Claim::DelegatePrev(file) => {
            call.words(&[CLAIM_DELEGATE_PREV]);
            call.opaque(file.as_bytes())?;
        }
        Claim::DelegPrevFh => call.words(&[CLAIM_DELEG_PREV_FH]),
        Claim::Fh => call.words(&[CLAIM_FH]),
    }
    Ok(call)
}

/// PUTROOTFH and LOOKUP down to the fixture directory: the current filehandle is `v000/d000`.
fn directory_handle() -> Result<Call> {
    let mut call = root();
    for name in FIXTURE_PATH {
        call = then(call, &lookup(name)?);
    }
    Ok(call)
}

/// The same walk, one LOOKUP further: the current filehandle is the fixture file.
fn file_handle() -> Result<Call> {
    Ok(then(directory_handle()?, &lookup(FIXTURE_FILE)?))
}

/// PUTROOTFH: the current filehandle the in-session steps start from.
fn root() -> Call {
    ops(&[OP_PUTROOTFH])
}

/// The pynfs reboot tests with many clients (RFC 8881 §8.4.2.1): the number of clients is the test's.
#[derive(Clone, Copy)]
pub(crate) enum Reboot {
    Rebt2a,
    Rebt2b,
    Rebt2c,
    Rebt3a,
    Rebt3b,
    Rebt3c,
    Rebt4a,
    Rebt4b,
    Rebt4c,
}

macro_rules! every_step {
    ($row:expr) => {
        reboot::Marks {
            lost: &[$row],
            stale: &[$row],
            reclaim: &[$row],
            complete: &[$row],
            fresh: &[$row],
            again: &[$row],
            again_complete: &[$row],
        }
    };
}

impl Reboot {
    /// What the server does, how many clients, and the rows the steps carry.
    pub(crate) fn plan(self) -> (RebootKind, usize, reboot::Marks) {
        use RebootKind::{DoubleReboot, DoubleReclaim, Reboot as Once};
        match self {
            Self::Rebt2a => (Once, 10, every_step!(REBT2A)),
            Self::Rebt2b => (Once, 100, every_step!(REBT2B)),
            Self::Rebt2c => (Once, 1000, every_step!(REBT2C)),
            Self::Rebt3a => (DoubleReboot, 10, every_step!(REBT3A)),
            Self::Rebt3b => (DoubleReboot, 100, every_step!(REBT3B)),
            Self::Rebt3c => (DoubleReboot, 1000, every_step!(REBT3C)),
            Self::Rebt4a => (DoubleReclaim, 10, every_step!(REBT4A)),
            Self::Rebt4b => (DoubleReclaim, 100, every_step!(REBT4B)),
            Self::Rebt4c => (DoubleReclaim, 1000, every_step!(REBT4C)),
        }
    }
}

/// REBT5: the rows the late reclaim's steps carry.
pub(crate) fn late_marks() -> reboot::Marks {
    reboot::Marks {
        lost: &[],
        stale: &[REBT5],
        reclaim: &[REBT5],
        complete: &[REBT5],
        ..reboot::Marks::default()
    }
}
