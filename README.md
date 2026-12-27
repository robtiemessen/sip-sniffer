<p align="center"><img src="assets/logo.svg" width="160" alt="SIP Sniffer logo"></p>
<h1 align="center">SIP Sniffer</h1>
<p align="center">See SIP INFO and RFC 2833 key presses on your network, live.</p>

SIP Sniffer listens on the network and shows DTMF key presses from VoIP calls, live, in a local web page and in the
terminal. It decodes the two common ways of sending them outside the audio:

- **RFC 2833 / RFC 4733**: telephone-event packets in the RTP stream
- **SIP INFO**: `application/dtmf-relay` and `application/dtmf` bodies. INFO messages without a digit are shown too

DTMF sent as audible tones in the audio (in-band) is not detected.

## Requirements

- macOS or Linux. Live capture has not yet been verified on either; reading capture files has been tested on macOS
- Python 3.9 or later, no extra packages (on macOS it comes with the Xcode command line tools)
- `tcpdump` for live capture (included with macOS)
- Administrator rights for live capture. Only `tcpdump` runs with them, not the web page or the decoder

## Quick start

```bash
git clone https://github.com/robtiemessen/sip-sniffer.git
cd sip-sniffer
```

Try the demo call first; it needs no administrator rights:

```bash
python3 sip_sniffer.py -r sample.pcap
```

Listen on the network:

```bash
python3 sip_sniffer.py
```

The page opens at <http://127.0.0.1:8533/>. Press Ctrl-C in the terminal to stop.

## Options

| Option | Meaning |
| --- | --- |
| `-i`, `--interface NAME` | Interface to listen on. Repeat for several. Default: the one with the default route |
| `-L`, `--list` | List interfaces and exit |
| `-p`, `--no-promiscuous` | Turn promiscuous mode off. It is on by default |
| `-r`, `--read FILE` | Read a pcap or pcapng file instead of the network. `-` reads from stdin |
| `--sip-port PORT` | TCP port carrying SIP. Repeat for several. Default: 5060 |
| `--port PORT` | Port for the web page. Default: 8533 |
| `--no-web` | Terminal output only |
| `--no-open` | Do not open the browser |
| `--all-sip` | Also print other SIP messages in the terminal |

SIP over UDP is recognised on any port. When you use `--sip-port`, include 5060 if you still want it.

## The web page

- **Top line**: what is being captured, the promiscuous mode status and the packet count.
- **Digit strips**: the digits of each stream joined together, for example `123#`.
- **Table**: one row per key press or message, newest first. Click a row for the full SIP message or RTP packet list.
- **RFC 2833 / SIP INFO / Other SIP**: choose what to show. Other SIP (INVITE, BYE and so on) is off at first.
- **Filter**: matches addresses, numbers, Call-ID and details. A single digit, `*` or `#` also finds that key.
- **Pause** freezes the display while capture continues. **Clear** empties this page only.
- **Export CSV** saves the rows that match the current filters.

The app keeps the latest 5,000 messages, including other SIP messages. The table shows at most 1,000 rows.

Remarks in the Details column:

| Text | Meaning |
| --- | --- |
| `from SDP` | The call setup was seen and confirms this is a telephone event |
| `guessed (no SDP seen)` | The call setup was missed; the packet was recognised by its shape |
| `no end packet seen` | The key press stopped without its end packet, usually because of packet loss |
| `SRTP: digit is encrypted` | A key was pressed, but the digit cannot be read |
| `no reply seen` | No answer to this SIP INFO message was captured |
| `sent 3×` | The same SIP INFO message was seen that many times, usually retransmissions |

## Seeing calls between other devices

Promiscuous mode makes the network card accept every packet that reaches it. A switch or Wi-Fi network normally only
delivers this computer's own traffic, so other calls need one of these:

1. **Mirror (SPAN) port.** Set the switch to copy the PBX or phone port to yours, connect by cable and choose that
   interface, for example `python3 sip_sniffer.py -i en5`.
2. **Capture on the PBX.** Replace `PBX` with its address. This needs SSH access and `tcpdump` on the PBX:

```bash
ssh root@PBX "tcpdump -i any -U -s0 -w - 'udp or tcp port 5060'" | python3 sip_sniffer.py -r -
```

## Troubleshooting

| Problem | What to check |
| --- | --- |
| Packet count stays at 0 | Wrong interface. List them with `-L` and choose one with `-i` |
| Packets arrive, but no messages | The calls may not reach this computer (see above), use TLS, or send DTMF in the audio |
| SIP over TCP is missing | Add its port with `--sip-port` |
| `promiscuous mode not active` | The interface did not report it as on. Try a wired interface |
| `Cannot use port 8533` | Another program, or another SIP Sniffer, uses it. Choose another with `--port` |

## Limits

- SIP over TLS cannot be decoded.
- Wi-Fi monitor mode is not supported.
- Behind NAT, the address in the SDP may differ from the real one. Events are then usually still found, but marked
  as guessed and without caller details.
- A call that passes through a captured proxy or PBX can appear once for each leg.

## Privacy and security

Key presses can include PINs and card numbers. Only capture on networks where you are allowed to.

- The page is only reachable from this computer. It has no password, so other users of the same computer can open it.
- SIP Sniffer writes nothing to disk. Exported CSV files and saved terminal output do contain the digits.

## How it works

`tcpdump` captures UDP and SIP-over-TCP packets and passes them to `sip_sniffer.py`, which:

1. removes the link and IP headers and reassembles IP fragments and TCP streams;
2. reads SIP messages and remembers from their SDP which addresses and payload types carry telephone events;
3. combines the RTP packets of one key press into a single event, and matches SIP INFO messages with their replies;
4. sends updates to the browser as server-sent events.

| File | Contents |
| --- | --- |
| `sip_sniffer.py` | Capture, decoding, web server and command line |
| `index.html` | The web page |
| `assets/` | The logo |
| `test_sip_sniffer.py` | Tests, using synthetic packets |
| `sample.pcap` | Demo call, also synthetic |

Run the tests:

```bash
python3 test_sip_sniffer.py
```

Recreate the demo call:

```bash
python3 test_sip_sniffer.py --sample sample.pcap
```

## License

[MIT](LICENSE)
