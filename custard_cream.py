import argparse
import base64
import binascii
import codecs
import re
import urllib.parse
from rich.console import Console
from rich.table import Table

console = Console()

HASH_SIGNATURES = {
    32: ["MD5", "NTLM"],
    40: ["SHA-1"],
    56: ["SHA-224", "SHA3-224"],
    64: ["SHA-256", "SHA3-256"],
    96: ["SHA-384", "SHA3-384"],
    128: ["SHA-512", "SHA3-512"]
}

def identify_hashes(text: str, table: Table):
    clean = text.strip()
    if re.fullmatch(r"^[a-fA-F0-9]+$", clean):
        length = len(clean)
        possible = HASH_SIGNATURES.get(length, [])
        if possible:
            table.add_row("Hash Signature", ", ".join(possible), f"Matched hexadecimal length ({length} chars)")

def try_base64(text: str, table: Table):
    try:
        decoded = base64.b64decode(text.encode("utf-8"), validate=True).decode("utf-8", errors="replace")
        if decoded and decoded != text:
            table.add_row("Base64", decoded, "Successfully decoded standard Base64")
    except Exception:
        pass

def try_hex(text: str, table: Table):
    clean = text.strip().replace(" ", "").replace("0x", "")
    if len(clean) % 2 == 0 and re.fullmatch(r"^[a-fA-F0-9]+$", clean):
        try:
            decoded = bytes.fromhex(clean).decode("utf-8", errors="replace")
            if decoded:
                table.add_row("Hexadecimal", decoded, "Decoded from byte array")
        except Exception:
            pass

def try_binary(text: str, table: Table):
    clean = text.strip().replace(" ", "")
    if re.fullmatch(r"^[01]+$", clean) and len(clean) % 8 == 0:
        try:
            chars = [chr(int(clean[i:i+8], 2)) for i in range(0, len(clean), 8)]
            decoded = "".join(chars)
            table.add_row("Binary (ASCII)", decoded, "Decoded from 8-bit blocks")
        except Exception:
            pass

def try_rot13(text: str, table: Table):
    decoded = codecs.decode(text, "rot_13")
    if decoded != text:
        table.add_row("ROT13 / Caesar", decoded, "Shifted alphabet by 13 positions")

def try_url(text: str, table: Table):
    decoded = urllib.parse.unquote(text)
    if decoded != text:
        table.add_row("URL Decoding", decoded, "Decoded percent-encoded characters")

def analyse_string(target: str):
    console.print(f"\n[bold green]CustardCream[/bold green] [dim]CTF Decoder v1.0.0[/dim]")
    console.print(f"Analysing input: [bold cyan]{target}[/bold cyan]\n")

    table = Table(title="Encoding & Hash Analysis")
    table.add_column("Type", style="cyan", no_wrap=True)
    table.add_column("Decoded Output / Match", style="bold")
    table.add_column("Notes", style="dim")

    identify_hashes(target, table)
    try_base64(target, table)
    try_hex(target, table)
    try_binary(target, table)
    try_url(target, table)
    try_rot13(target, table)

    if table.row_count > 0:
        console.print(table)
    else:
        console.print("[yellow]No common encodings or hash lengths identified.[/yellow]")
    console.print()

def main():
    parser = argparse.ArgumentParser(description="CustardCream - CTF Encoding & Hash Analyser")
    parser.add_argument("-s", "--string", required=True, help="Target string or ciphertext to analyse")
    args = parser.parse_args()

    analyse_string(args.string)

if __name__ == "__main__":
    main()
