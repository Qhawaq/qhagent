# Windows installer

`qhagent-setup-X.Y.Z.exe` runs on Windows 10 or later and Windows Server 2016 or later, 64 and 32 bit.
It needs administrator rights and an **activation code**, created by the administrator of the server.

1. Paste the code and check the name of the server and of the computer.
2. The installer writes the configuration, starts the service and shows the state.
3. "Waiting for approval" is the normal end: the administrator compares the fingerprint, approves the
   computer, and it becomes active by itself. The Start menu entry *qhagent status* shows the state.

Running a newer installer updates the programs and keeps the registration; it can also register the
computer again with a new code. Removal, from the Windows settings, deletes service, programs,
configuration, key and certificate, and asks about the logs.

## Unattended

```bat
qhagent-setup-X.Y.Z.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /CODEFILE="C:\code.txt" /LOG="C:\setup.log"
```

Add `/PROXY=http://proxy.example:3128` if needed. Without `/CODEFILE` it updates a configured computer.
Exit code 0: done; 10: programs installed, but activation or service failed. `/CODEFILE` is a file
because a command line can be read by every user; delete it afterwards.

## What the code contains

Address of the server, name of the computer, one-time token, CA of the server and the public keys
the agent will trust. It is a secret until used, and whoever provides it will manage the computer:
accept it only from someone you trust.
