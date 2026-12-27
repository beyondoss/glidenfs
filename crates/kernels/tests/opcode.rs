//! The wire numbers of RFC 8881 §16.2 against the operation enum. A unit test:
//! the table is what every request is read through.
use glidenfs_kernels::opcode::OpCode;

#[test]
fn every_operation_number_reads_back_and_no_other() {
    for number in 0..=20_000 {
        let named = OpCode::from_wire(number).map(OpCode::wire);
        let is_operation = (3..=58).contains(&number) || number == 10044;
        assert_eq!(named, is_operation.then_some(number), "{number}");
    }
    // Our own operation, outside every number NFS uses.
    let append = OpCode::from_wire(OpCode::Append.wire());
    assert_eq!(append, Some(OpCode::Append));
}
