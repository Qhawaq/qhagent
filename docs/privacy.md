# Privacy policy

qhagent lets an organization manage its computers. It sends data to **one server: the one named in
the activation code**, or in `agent.toml`. That server belongs to the organization that manages the
computer, not to the authors of qhagent. **The authors receive nothing**: no telemetry, no crash
reports, no check for updates.

The installer shows the name of that server and asks for confirmation before it configures anything.

## What is sent to the server

| Data | Content |
|---|---|
| Contact, every few minutes | Name given to the computer, host name, operating system, architecture, version and state of the agent |
| Software inventory | Installed programs with version, publisher, installation date and folder; updates and system components. On Windows it includes programs installed only for the users signed in at that moment. A folder or a registry path can contain the name or the identifier of a user |
| Hardware inventory | Manufacturer and model, serial numbers, UUID and asset tag, firmware, processor, memory, disks, network adapters with their addresses, TPM |
| Update state | Available updates, pending restart, health of the update system |
| Results of jobs | What a signed job did, with the end of the installer's log |

The server also sees the IP address of the connection, as any server does. The agent does not read
documents, mail, browsing history, passwords or keystrokes.

Schedules and plugins can be changed by the organization, with a signed configuration.

## Other connections

- Windows Update or the package sources of the system, to look for and install updates;
- the addresses of installers written in a signed job, only if the policy of the computer allows them.

## What stays on the computer

Configuration, private key, audit log, log files and results waiting to be sent, in
`C:\ProgramData\qhagent` or `/etc/qhagent` and `/var/lib/qhagent`. On Windows only SYSTEM and the
administrators can read them, except a short status that every user can see.

## Stopping it

Stopping the service (`qhagent service stop`, `systemctl stop qhagent`) stops every transfer. On
Windows, removal from the settings also deletes configuration, key, certificate and pending results,
and asks about the logs.

## Your data

For what the server keeps, for how long, and to see or delete it, ask the organization that manages
the computer: it decides how the data is used. For this document, open an issue on GitHub.
