import requests
import os
import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from threading import Lock

file_target = "target2.txt"
file_result = "result.txt"

headers = {
    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Cyberfox/52.0'
}

# Blacklist & error keywords
blacklist = [
    "google", "policies", "support", "googleusercontent", "accounts.google",
    "duckduckgo.com", "duck.ai", "apple.com", "play.google.com", 
    "reddit.com", "substack.com"
]

# Tambahkan filter kata kunci pengalihan bawaan server agar tidak memicu False Positive
error_keywords = [
    "An uncaught Exception", "Fatal error", "ErrorException", 
    "Stack trace", "CodeIgniter", "database error",
    "Moved Permanently", "permanently moved", "Object moved"
]

# Lock untuk thread-safe writing ke file
result_lock = Lock()

def is_blacklisted(url):
    return any(bad_word in url.lower() for bad_word in blacklist)

def clean_url(url):
    # 1. Potong bagian login/admin dengan ekstensi file (.php, .aspx, dll)
    url_target = re.sub(r'/(?:login|index|login_user|login_admin|home|adminlogin|c_login|default)\.(?:php|aspx|do|html|aspx\?.*|php\?.*)$', '/', url, flags=re.IGNORECASE)
    
    # 2. Perbaikan Baru: Potong routing login modern tanpa ekstensi file (efek dork baru lu)
    url_target = re.sub(r'/(?:login|login_user|login_admin|admin_login|auth)$', '/', url_target, flags=re.IGNORECASE)
    
    # 3. Kunci Utama: Pastikan folder induk selalu ditutup dengan '/' agar web server tidak melempar respons 301 zonk
    if not url_target.endswith('/'):
        url_target += '/'
        
    return url_target

def scan_url(url):
    url = url.strip()
    if not url:
        return None

    if is_blacklisted(url):
        return None

    url_target = clean_url(url)

    try:
        response = requests.get(url_target, headers=headers, allow_redirects=False, timeout=7)
        body_text = response.text
        body_length = len(body_text)

        # Skip jika ada error keyword atau pesan pengalihan permanen bawaan server Apache/Nginx
        if any(err_word in body_text for err_word in error_keywords):
            print(f"[-] Skip (False Positive / Server Error): {url_target}")
            return None

        if response.status_code in [301, 302, 307]:
            if body_length > 500:
                result = f"[VULN EAR] -> {url_target} ({body_length} bytes)"
                print(result)
                
                with result_lock:
                    with open(file_result, "a", encoding="utf-8") as res_file:
                        res_file.write(f"{url_target}\n")
                return result
            else:
                print(f"[-] Aman (Normal Redirect): {url_target}")
        else:
            print(f"[-] Skip (Status {response.status_code}): {url_target}")

    except requests.exceptions.RequestException:
        print(f"[!] Gagal koneksi: {url_target}")
    except Exception as e:
        print(f"[!] Error pada {url_target} : {e}")
    
    return None

# ===================== MAIN =====================
if not os.path.exists(file_target):
    print(f"[-] Error: File {file_target} tidak ditemukan!")
    exit()

print("[*] Membaca target...")
with open(file_target, "r", encoding="utf-8") as f:
    targets = f.readlines()

print(f"[*] Memulai scanning dengan {len(targets)} target (Multithreading)...")
print("=======================================================")

# Kosongkan file result di awal
open(file_result, "w", encoding="utf-8").close()

# Jumlah worker yang dioptimalkan
MAX_WORKERS = 60

with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
    future_to_url = {executor.submit(scan_url, url): url for url in targets}
    
    for future in as_completed(future_to_url):
        future.result()

print("=======================================================")
print(f"[*] Scanning selesai! Hasil bersih tanpa prank disimpan di {file_result}")