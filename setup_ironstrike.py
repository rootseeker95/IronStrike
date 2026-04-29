"""IronStrike first-time setup: check nmap, download Exploit-DB, configure NVD API key."""

import shutil
import sys
import urllib.request
from pathlib import Path

from colorama import init as colorama_init, Fore, Style

from utils.apikeys import save_nvd_api_key

colorama_init(autoreset=False)

BASE_DIR = Path(__file__).parent
EXPLOITDB_DIR = BASE_DIR / "wordlists" / "exploitdb"

EXPLOITDB_FILES = [
    (
        "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv",
        "files_exploits.csv",
    ),
    (
        "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_shellcodes.csv",
        "files_shellcodes.csv",
    ),
]


def check_nmap() -> bool:
    print(f"\n{Fore.CYAN}[SETUP]{Style.RESET_ALL} Checking for nmap...")
    if shutil.which("nmap"):
        print(f"{Fore.GREEN}[OK]{Style.RESET_ALL} nmap found in PATH")
        return True
    else:
        print(f"{Fore.RED}[MISSING]{Style.RESET_ALL} nmap NOT found in PATH")
        print(f"      Install instructions:")
        print(f"        Linux  : sudo apt install nmap   OR  sudo yum install nmap")
        print(f"        macOS  : brew install nmap")
        print(f"        Windows: https://nmap.org/download.html")
        print(f"      Modules 'portscan' and 'servicedetect' require nmap.")
        return False


def _make_reporthook(filename: str):
    def reporthook(block_num, block_size, total_size):
        downloaded = block_num * block_size
        mb = downloaded / (1024 * 1024)
        if total_size > 0:
            pct = min(100, int(downloaded * 100 / total_size))
            total_mb = total_size / (1024 * 1024)
            print(
                f"\r  {Fore.CYAN}{filename}{Style.RESET_ALL}: "
                f"{mb:.1f} / {total_mb:.1f} MB ({pct}%)",
                end="",
                flush=True,
            )
        else:
            print(f"\r  {Fore.CYAN}{filename}{Style.RESET_ALL}: {mb:.1f} MB downloaded", end="", flush=True)
    return reporthook


def download_exploitdb() -> None:
    print(f"\n{Fore.CYAN}[SETUP]{Style.RESET_ALL} Downloading Exploit-DB index...")
    EXPLOITDB_DIR.mkdir(parents=True, exist_ok=True)

    for url, filename in EXPLOITDB_FILES:
        dest = EXPLOITDB_DIR / filename

        if dest.exists():
            size_mb = dest.stat().st_size / (1024 * 1024)
            print(
                f"{Fore.GREEN}[OK]{Style.RESET_ALL} {filename} already exists "
                f"({size_mb:.1f} MB) -- skipping download"
            )
            continue

        print(f"  Downloading {filename}...")
        print(f"  URL: {url}")
        try:
            urllib.request.urlretrieve(url, dest, reporthook=_make_reporthook(filename))
            print()
            size_mb = dest.stat().st_size / (1024 * 1024)
            print(f"{Fore.GREEN}[OK]{Style.RESET_ALL} {filename} downloaded ({size_mb:.1f} MB)")
        except Exception as e:
            print()
            print(f"{Fore.RED}[FAIL]{Style.RESET_ALL} Failed to download {filename}: {e}")
            print(f"      You can manually download it from:")
            print(f"      {url}")
            print(f"      and save it to: {dest}")


def setup_api_key() -> None:
    print(f"\n{Fore.CYAN}[SETUP]{Style.RESET_ALL} NVD API Key Configuration")
    print(f"  The VulnScan module uses the NVD (National Vulnerability Database) API.")
    print(f"  A free API key increases your rate limit from 5 to 50 requests per 30 seconds.")
    print(f"  Get your free key at: https://nvd.nist.gov/developers/request-an-api-key")
    print(f"  You can also set the environment variable: IRONSTRIKE_NVD_API_KEY")
    print()

    try:
        key = input(f"{Fore.CYAN}Enter NVD API key (or press Enter to skip): {Style.RESET_ALL}").strip()
    except (EOFError, KeyboardInterrupt):
        print()
        key = ""

    if key:
        if save_nvd_api_key(key):
            print(f"{Fore.GREEN}[OK]{Style.RESET_ALL} NVD API key saved to ~/.ironstrike/config.json")
        else:
            print(f"{Fore.RED}[FAIL]{Style.RESET_ALL} Failed to save NVD API key")
    else:
        print(f"{Fore.YELLOW}[SKIP]{Style.RESET_ALL} Skipped NVD API key setup")
        print(f"      VulnScan will still work but will be rate-limited to 5 req/30s")


def main():
    print(f"\n{Fore.RED}{'='*60}")
    print(f"  IronStrike  -  First-Time Setup")
    print(f"{'='*60}{Style.RESET_ALL}\n")

    check_nmap()
    download_exploitdb()
    setup_api_key()

    print(f"\n{Fore.GREEN}[SETUP]{Style.RESET_ALL} Setup complete!")
    print(f"  Run {Fore.CYAN}python ironstrike.py{Style.RESET_ALL} to launch the interactive shell.\n")


if __name__ == "__main__":
    main()
