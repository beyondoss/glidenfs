use super::*;
use crate::status::{BADNAME, INVAL, NAMETOOLONG};

// A component4 as it arrives: XDR first, then the name rules.
fn wire_component(bytes: &[u8]) -> Result<&[u8]> {
    component(Input(bytes).opaque(usize::MAX)?)
}

#[test]
fn component_limits_apply_after_xdr_decoding() -> Result<()> {
    let mut args = Output::default();
    args.opaque(&[b'a'; 255])?;
    assert_eq!(wire_component(&args.0)?, &[b'a'; 255]);
    args.0.clear();
    args.opaque(&[b'a'; 256])?;
    assert_eq!(wire_component(&args.0), Err(NAMETOOLONG));
    args.0.pop();
    assert_eq!(wire_component(&args.0), Err(crate::xdr::BAD_XDR));
    Ok(())
}

#[test]
fn name_is_one_component() {
    assert_eq!(wire_component(&[0; 4]), Err(INVAL));
    for name in [b"..".as_slice(), b".", b"/", b"other/path", b"x\0y"] {
        let mut wire = Output::default();
        assert!(wire.opaque(name).is_ok());
        assert_eq!(wire_component(&wire.0), Err(BADNAME));
    }
}
