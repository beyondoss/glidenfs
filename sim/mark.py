import re
p="crates/state/src/holding/conflict.rs"; s=open(p).read()
s=re.sub(r'.*@@lapsed-client.*\n','',s)
s=re.sub(r'(pub\(crate\) fn end_first\([^{]*\{\n)',r'\1        std::eprintln!("@@lapsed-client-in-the-way");\n',s,count=1)
open(p,"w").write(s)
