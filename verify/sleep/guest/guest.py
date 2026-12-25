# A sandbox: runs what the host asks, one line each way, in one namespace that keeps open files and locks.
#   in:  <base64 of Python>   out: OK <base64 of repr(out)> | ERR <base64 of the traceback>
import base64, socket, sys, traceback
link = socket.create_connection(("10.50.0.1", 9000)).makefile("rw")
print("HELLO", sys.argv[1], file=link, flush=True)
here = {}
while True:
    line = link.readline()
    if not line:
        break
    try:
        here["out"] = None
        exec(base64.b64decode(line).decode(), here)
        word, said = "OK", repr(here["out"])
    except BaseException:
        word, said = "ERR", traceback.format_exc()
    print(word, base64.b64encode(said.encode()).decode(), file=link, flush=True)
