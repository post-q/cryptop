# cryptop

A TOP/HTOP/BTOP like Terminal User Interface (TUI), but focusing on observable cryptography.

Powered by Zeek, Cryptop passively monitors and visualizes cryptographic activity from network traffic.


<img width="1184" height="914" alt="image" src="https://github.com/user-attachments/assets/83da63c3-c183-4aed-9e35-0a6e0991d7c6" />


## Prereqs

You will need [`Zeek`](https://zeek.org/) for it to run.

Running Zeek:
```
IFACE=$(ip route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++) if($i=="dev") print $(i+1)}')

sudo zeek -i "$IFACE" -C LogAscii::use_json=T
```

## Install

```sh
cargo install --path .
cryptop -l /opt/zeek/logs/current/ssl.log -i 2   # defaults: ./ssl.log, 5s; tails sibling ssh.log too
```
