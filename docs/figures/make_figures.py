"""Draws the report and slide figures into docs/figures/. Needs matplotlib.

Usage (from the repo root): python docs/figures/make_figures.py
"""
import os

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch

OUT = os.path.dirname(os.path.abspath(__file__))
INK = "#1f2933"
MUTED = "#52606d"
BLUE = "#2f6fb3"
BLUE_BG = "#e3eefa"
GREEN = "#2e7d4f"
GREEN_BG = "#e2f2e8"
AMBER = "#a86a00"
AMBER_BG = "#fbf0d9"
GREY_BG = "#eef1f4"
FONT = "DejaVu Sans"

plt.rcParams["font.family"] = FONT


def box(ax, x, y, w, h, text, fg=INK, bg=GREY_BG, size=10, bold=False):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.02,rounding_size=0.08",
                                linewidth=1.2, edgecolor=fg, facecolor=bg, zorder=3))
    ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=size,
            color=fg, fontweight="bold" if bold else "normal", zorder=4)


def arrow(ax, x1, y1, x2, y2, color=MUTED, style="-|>", lw=1.2, ls="-"):
    ax.annotate("", xy=(x2, y2), xytext=(x1, y1),
                arrowprops=dict(arrowstyle=style, color=color, lw=lw, linestyle=ls,
                                shrinkA=0, shrinkB=0))


def architecture():
    fig, ax = plt.subplots(figsize=(10, 6.2))
    ax.set_xlim(0, 10)
    ax.set_ylim(0, 6.2)
    ax.axis("off")

    layers = [
        (5.0, "Application", "server.py        client.py        protocol.py", BLUE, BLUE_BG),
        (3.9, "Pipeline", "worker.py  (EncryptionWorker / DecryptionWorker threads, sequence numbers)", GREEN, GREEN_BG),
        (2.8, "Security control", "auth.py  (passwords, users)      e2e.py*  (signed envelopes)      trust store*", AMBER, AMBER_BG),
        (1.7, "Key management", "key_manager.py  (keystore, key wrapping)      key_exchange.py  (ECDH + HKDF)", AMBER, AMBER_BG),
        (0.6, "Primitives", "block_cipher.py (AES-EAX)      asymmetric.py (RSA-OAEP)\nsignatures.py (RSA-PSS)      hashing.py (SHA-256, PBKDF2)",
         INK, GREY_BG),
    ]
    for y, name, content, fg, bg in layers:
        ax.text(0.1, y + 0.4, name, ha="left", va="center", fontsize=10.5, color=fg, fontweight="bold")
        box(ax, 2.0, y, 7.9, 0.8, content, fg=fg, bg=bg, size=9.5)
    for y in (5.0, 3.9, 2.8, 1.7):
        arrow(ax, 5.95, y, 5.95, y - 0.3)
    ax.text(2.0, 0.15, "Arrows: allowed import direction.   * planned (Phases 2-3).   config.py holds all parameters.",
            fontsize=8.5, color=MUTED)
    fig.tight_layout()
    fig.savefig(os.path.join(OUT, "architecture.png"), dpi=200)
    plt.close(fig)


def handshake():
    fig, ax = plt.subplots(figsize=(10, 7.4))
    ax.set_xlim(0, 10)
    ax.set_ylim(0, 7.4)
    ax.axis("off")
    cx, sx = 1.6, 8.4
    box(ax, cx - 1.1, 6.75, 2.2, 0.5, "Client", fg=BLUE, bg=BLUE_BG, bold=True)
    box(ax, sx - 1.1, 6.75, 2.2, 0.5, "Server", fg=GREEN, bg=GREEN_BG, bold=True)
    ax.plot([cx, cx], [0.2, 6.75], color=MUTED, lw=1, ls=":")
    ax.plot([sx, sx], [0.2, 6.75], color=MUTED, lw=1, ls=":")

    def msg(y, text, left_to_right=True, color=INK, sub=None):
        if left_to_right:
            arrow(ax, cx, y, sx, y, color=color)
        else:
            arrow(ax, sx, y, cx, y, color=color)
        ax.text(5.0, y + 0.12, text, ha="center", va="bottom", fontsize=9.5, color=color)
        if sub:
            ax.text(5.0, y - 0.1, sub, ha="center", va="top", fontsize=8, color=MUTED)

    def note(x, y, text, w=2.5):
        box(ax, x - w / 2, y - 0.28, w, 0.56, text, fg=MUTED, bg="white", size=8)

    msg(6.2, "1. HELLO { client_eph (P-256), client_nonce }", sub="plaintext")
    msg(5.35, "2. SERVER_HELLO { server_eph, server_nonce, server_sig }", False, color=GREEN,
        sub="server_sig = RSA-PSS(server key, h),  h = SHA-256(transcript)")
    note(cx, 4.55, "3. verify server_sig\nwith pinned server key")
    box(ax, 3.3, 3.55, 4.4, 0.6,
        "4. both: ECDH shared secret -> HKDF-SHA256\n-> k_c2s, k_s2c; discard ephemeral private keys",
        fg=AMBER, bg=AMBER_BG, size=8.5)
    msg(2.95, "5. AUTH { username, password, client_sig }", color=BLUE,
        sub="encrypted under k_c2s;  client_sig = RSA-PSS(user key, SHA-256(h || \"client\"))")
    note(sx, 2.15, "6. check PBKDF2 password\nand client_sig")
    msg(1.4, "7. AUTH_OK / AUTH_FAIL", False, color=GREEN, sub="encrypted under k_s2c")
    msg(0.55, "MSG records { seq, nonce, ciphertext, tag }", True, color=MUTED,
        sub="AES-128-EAX, seq bound as associated data")
    fig.tight_layout()
    fig.savefig(os.path.join(OUT, "handshake.png"), dpi=200)
    plt.close(fig)


def message_flow():
    fig, ax = plt.subplots(figsize=(10, 4.2))
    ax.set_xlim(0, 10)
    ax.set_ylim(0, 4.2)
    ax.axis("off")
    box(ax, 0.2, 2.6, 2.4, 1.2, "Alice's client\nsign (RSA-PSS)\nencrypt (AES-EAX)\nwrap key (RSA-OAEP)", fg=BLUE, bg=BLUE_BG, size=9)
    box(ax, 3.8, 2.6, 2.4, 1.2, "Server\nchecks 'from'\nrelays unchanged\n(cannot decrypt)", fg=GREEN, bg=GREEN_BG, size=9)
    box(ax, 7.4, 2.6, 2.4, 1.2, "Bob's client\nverify signature\ncheck replay\nunwrap + decrypt", fg=BLUE, bg=BLUE_BG, size=9)
    arrow(ax, 2.6, 3.2, 3.8, 3.2, color=INK)
    arrow(ax, 6.2, 3.2, 7.4, 3.2, color=INK)
    ax.text(3.2, 3.3, "E2E_MSG", ha="center", va="bottom", fontsize=8, color=MUTED)
    ax.text(6.8, 3.3, "E2E_MSG", ha="center", va="bottom", fontsize=8, color=MUTED)
    box(ax, 0.2, 0.3, 9.6, 1.7,
        "Envelope:  to, from, session, counter, ts, msg_id,\n"
        "wrapped_key = RSA-OAEP(Bob's key, k_msg),  nonce, ciphertext, tag = AES-EAX(k_msg, text),\n"
        "sig = RSA-PSS(Alice's key, canonical JSON of all other fields)\n"
        "Each hop also travels inside that user's encrypted channel (k_c2s / k_s2c).",
        fg=INK, bg=GREY_BG, size=9)
    fig.tight_layout()
    fig.savefig(os.path.join(OUT, "message_flow.png"), dpi=200)
    plt.close(fig)


if __name__ == "__main__":
    architecture()
    handshake()
    message_flow()
    print("Figures written to", OUT)
