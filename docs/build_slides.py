"""Builds the presentation as docs/out/SecuGraphy-Presentation.pptx. Needs python-pptx.

Usage (from the repo root): python docs/build_slides.py
Run docs/figures/make_figures.py first if the figures changed.
"""
import os

from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.util import Emu, Inches, Pt

DOCS = os.path.dirname(os.path.abspath(__file__))
FIG = os.path.join(DOCS, "figures")
OUT = os.path.join(DOCS, "out")

NAVY = RGBColor(0x1F, 0x3A, 0x5F)
ACCENT = RGBColor(0x2F, 0x6F, 0xB3)
INK = RGBColor(0x1F, 0x29, 0x33)
MUTED = RGBColor(0x52, 0x60, 0x6D)
LIGHT = RGBColor(0xF3, 0xF6, 0xF9)
WHITE = RGBColor(0xFF, 0xFF, 0xFF)
GREEN = RGBColor(0x2E, 0x7D, 0x4F)
AMBER = RGBColor(0xA8, 0x6A, 0x00)
FONT = "Calibri"

W, H = Inches(13.333), Inches(7.5)


def _text(frame, lines, size=18, color=INK, bold_first=False, space=8, bullet=False):
    frame.word_wrap = True
    frame.clear()
    for i, line in enumerate(lines):
        p = frame.paragraphs[0] if i == 0 else frame.add_paragraph()
        bold = False
        if isinstance(line, tuple):
            line, bold = line
        p.text = ("•  " if bullet else "") + line
        p.space_after = Pt(space)
        for r in p.runs:
            r.font.name = FONT
            r.font.size = Pt(size)
            r.font.color.rgb = color
            r.font.bold = bold or (bold_first and i == 0)


def _box(slide, x, y, w, h, fill=None, line=None):
    shp = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, x, y, w, h)
    if fill is None:
        shp.fill.background()
    else:
        shp.fill.solid()
        shp.fill.fore_color.rgb = fill
    if line is None:
        shp.line.fill.background()
    else:
        shp.line.color.rgb = line
    shp.shadow.inherit = False
    return shp


def _textbox(slide, x, y, w, h, lines, **kw):
    tb = slide.shapes.add_textbox(x, y, w, h)
    _text(tb.text_frame, lines, **kw)
    return tb


class Deck:
    def __init__(self):
        self.prs = Presentation()
        self.prs.slide_width, self.prs.slide_height = W, H
        self.blank = self.prs.slide_layouts[6]
        self.n = 0

    def slide(self, title, kicker=None):
        s = self.prs.slides.add_slide(self.blank)
        self.n += 1
        _box(s, 0, 0, W, Inches(0.12), fill=ACCENT)
        if kicker:
            _textbox(s, Inches(0.6), Inches(0.35), Inches(12), Inches(0.4), [kicker.upper()],
                     size=12, color=ACCENT, bold_first=True)
        _textbox(s, Inches(0.6), Inches(0.65), Inches(12.1), Inches(0.9), [title], size=30, color=NAVY,
                 bold_first=True)
        _textbox(s, Inches(12.3), Inches(7.0), Inches(0.8), Inches(0.35), [str(self.n)], size=11, color=MUTED)
        _textbox(s, Inches(0.6), Inches(7.0), Inches(6), Inches(0.35), ["SecuGraphy  ·  CSE461"], size=11,
                 color=MUTED)
        return s

    def bullets(self, title, items, kicker=None, size=24):
        s = self.slide(title, kicker)
        _textbox(s, Inches(0.6), Inches(1.7), Inches(12.1), Inches(5.1), items, size=size, bullet=True,
                 space=18)
        return s

    def figure(self, title, path, kicker=None, caption=None, height=5.2):
        s = self.slide(title, kicker)
        pic = s.shapes.add_picture(path, 0, Inches(1.6), height=Inches(height))
        pic.left = int((W - pic.width) / 2)
        if caption:
            _textbox(s, Inches(0.6), Inches(6.55), Inches(12.1), Inches(0.4), [caption], size=13, color=MUTED)
        return s

    def table(self, title, rows, widths, kicker=None, size=14, top=1.7, note=None, status_col=None):
        s = self.slide(title, kicker)
        nrows, ncols = len(rows), len(rows[0])
        row_h = Inches(0.62)
        shape = s.shapes.add_table(nrows, ncols, Inches(0.6), Inches(top), Inches(sum(widths)), row_h * nrows)
        tbl = shape.table
        for c, w in enumerate(widths):
            tbl.columns[c].width = Inches(w)
        for r, row in enumerate(rows):
            for c, val in enumerate(row):
                cell = tbl.cell(r, c)
                cell.margin_left = cell.margin_right = Inches(0.08)
                cell.vertical_anchor = MSO_ANCHOR.MIDDLE
                cell.fill.solid()
                cell.fill.fore_color.rgb = NAVY if r == 0 else (LIGHT if r % 2 else WHITE)
                color = WHITE if r == 0 else INK
                if r and status_col == c:
                    color = GREEN if val.startswith(("Done", "Implemented", "Tested")) else AMBER
                _text(cell.text_frame, [val], size=size, color=color, bold_first=(r == 0 or status_col == c),
                      space=0)
        if note:
            _textbox(s, Inches(0.6), Inches(6.45), Inches(12.1), Inches(0.5), [note], size=13, color=MUTED)
        return s

    def save(self, path):
        self.prs.save(path)


def build():
    d = Deck()

    # 1. Title
    s = d.prs.slides.add_slide(d.blank)
    d.n += 1
    _box(s, 0, 0, W, H, fill=NAVY)
    _box(s, Inches(0.8), Inches(2.45), Inches(1.2), Inches(0.08), fill=RGBColor(0x8F, 0xB8, 0xE8))
    _textbox(s, Inches(0.8), Inches(2.7), Inches(11.5), Inches(1.2), ["SecuGraphy"], size=54, color=WHITE,
             bold_first=True)
    _textbox(s, Inches(0.8), Inches(3.75), Inches(11.5), Inches(0.8),
             ["A secure communication suite in Python"], size=26, color=RGBColor(0xD6, 0xE4, 0xF5))
    _textbox(s, Inches(0.8), Inches(5.3), Inches(11.5), Inches(1.2),
             ["CSE461 Cryptography and Security  ·  Ain Shams University  ·  Fall 2026",
              "Team: [member names]"], size=16, color=RGBColor(0xD6, 0xE4, 0xF5))

    d.bullets("What we set out to protect", [
        "A terminal chat service: users register, log in, and send private 1-to-1 messages over TCP",
        "The attacker owns the network: can read, change, drop, replay and inject any packet",
        "The server relays messages but must not be able to read them",
        "Keys and passwords on disk must be useless if the files are stolen",
        "Goal: cover all six spec modules in one working, tested system",
    ], kicker="Problem")

    d.table("Six spec modules, one design", [
        ["Spec module", "What SecuGraphy uses", "Where"],
        ["Block cipher", "AES-128 in EAX mode (encryption + authentication tag)", "block_cipher.py"],
        ["Public key cryptosystem", "RSA-2048 (OAEP wrap, PSS signatures) + ECDH on P-256", "asymmetric.py, signatures.py, key_exchange.py"],
        ["Hashing", "SHA-256 in signatures, HKDF, fingerprints; PBKDF2 for passwords", "hashing.py, key_exchange.py"],
        ["Key management", "Ephemeral channel keys, encrypted keystore, pinned keys", "key_manager.py, key_exchange.py"],
        ["Authentication", "Signed handshake + password + proof of private key", "auth.py, server.py"],
        ["Internet services", "Multithreaded TCP server, worker-thread record layer", "server.py, client.py, worker.py"],
    ], [3.0, 5.6, 3.5], kicker="Spec coverage", size=17)

    d.figure("Layered architecture", os.path.join(FIG, "architecture.png"), kicker="Design",
             caption="Each layer imports only from layers below it. All crypto parameters live in config.py.")

    d.figure("Signed ECDH handshake (station-to-station)", os.path.join(FIG, "handshake.png"),
             kicker="Design", height=5.0,
             caption="Fresh P-256 keys per connection, both ends sign the transcript, HKDF gives one key per direction.")

    d.bullets("Record layer: the course worker threads, hardened", [
        "EncryptionWorker / DecryptionWorker threads from the spec skeleton, one pair per connection",
        "Fresh random nonce for every record (the skeleton reused one EAX object, so one nonce)",
        "Sequence number 0, 1, 2 … bound to each record as EAX associated data",
        "Receiver accepts only last + 1: replay, drop or reorder closes the connection",
        "Separate client→server and server→client keys: a reflected record fails its tag",
        "No plaintext hash on the wire: the EAX tag already proves integrity",
    ], kicker="Design")

    d.table("PKI without a certificate authority", [
        ["Use", "Signed by", "What it proves", "Status"],
        ["Signed handshake", "Server and user RSA keys, over the transcript", "Both ends are who they claim; DH values not swapped", "Implemented"],
        ["Pinned server key", "Trust on first use (like SSH)", "Same server every time", "Phase 2"],
        ["Server-signed key records", "Server key, over (user, fingerprint, time)", "Contact's key came from the directory", "Phase 2"],
        ["Signed messages", "Sender key, RSA-PSS per envelope", "Who wrote it; not changed (non-repudiation)", "Phase 3"],
    ], [2.8, 3.7, 4.0, 1.6], kicker="Key management", size=17, status_col=3,
        note="Pinning plus /verify fingerprint codes (like Signal safety numbers) stops even a dishonest server from swapping keys.")

    d.figure("End-to-end messages", os.path.join(FIG, "message_flow.png"), kicker="Design", height=4.3,
             caption="The server relays envelopes unchanged and cannot unwrap the message key. Signature and replay fields arrive in Phase 3.")

    d.bullets("Authentication and key storage", [
        "Server proves itself: RSA-PSS signature over the handshake transcript",
        "User proves two factors: password (PBKDF2 check) and private key (signature over h || \"client\")",
        "Passwords stored as PBKDF2-HMAC-SHA256, random salt, 600,000 rounds",
        "Private keys stored AES-EAX encrypted under a password-derived key, with its own salt",
        "Abuse limits: 5 failed logins → 30 s lockout, 10 s auth timeout, 50 connections, 64 KiB lines",
    ], kicker="Authentication")

    d.table("Three attacks we found in v1, now fixed", [
        ["Attack on the first version", "Why it worked", "Fix"],
        ["Offline password cracking from a packet capture", "Each record carried SHA-256(plaintext); the login record holds the password", "Hash removed; EAX tag only"],
        ["Login replay", "Client chose the session key; replaying two lines rebuilt the session", "Signed ECDH: server adds fresh randomness"],
        ["Replay, reorder, reflection in a session", "No sequence numbers; one key for both directions", "Authenticated seq + per-direction keys"],
    ], [3.6, 5.0, 3.5], kicker="Security analysis", size=17,
        note="Each attack is reproduced by an integration test against a real server socket.")

    d.table("Testing: 83 automated tests, all passing", [
        ["Area", "Tests", "Highlights"],
        ["Primitives", "28", "AES tamper and AAD, OAEP, PSS wrong key / changed data, SHA-256 known answers"],
        ["Key exchange and keys", "16", "Both sides derive the same keys, transcript binding, bad curve points, keystore"],
        ["Authentication", "12", "Salts, unknown users, username rules, short passwords"],
        ["Record layer", "14", "Replay, drop, reorder, changed seq, no plaintext hash"],
        ["Integration (real sockets)", "13", "Server blindness, replayed login, wrong server or user key, DoS limits, live reflection"],
    ], [3.4, 1.2, 7.5], kicker="Integration and testing", size=17,
        note="Run with: python test_suite.py    ·    Phase 2 and 3 tests are specified in the report (Section 7.4).")

    d.bullets("Live demo", [
        "Start the server; register alice and bob",
        "alice: /users, then @bob hello  →  bob reads it; the server log shows only ciphertext",
        "Wireshark / packet log: only HELLO, SERVER_HELLO and encrypted MSG records",
        "Replay a captured login  →  rejected with a tamper alert",
        "Wrong server key  →  client refuses to connect",
    ], kicker="Demo")

    d.bullets("Limits and future work", [
        "Messages have no forward secrecy (long-term RSA wrapping); the channel does. Fix: a double ratchet",
        "The server still sees metadata: who talks to whom, when, message sizes",
        "Trust on first use cannot catch an attack already present at first contact; users must compare fingerprints",
        "Next: room messages (one wrapped key per member), size padding, a graphical client",
    ], kicker="Conclusion")

    s = d.slide("Questions?", kicker="Thank you")
    _textbox(s, Inches(0.6), Inches(2.2), Inches(12), Inches(3), [
        "Code: github.com/RogerSalama/SecuGraphy",
        "Report, SRS and test results are in the submission package.",
    ], size=22, color=INK)

    os.makedirs(OUT, exist_ok=True)
    path = os.path.join(OUT, "SecuGraphy-Presentation.pptx")
    d.save(path)
    print("built", path)


if __name__ == "__main__":
    build()
