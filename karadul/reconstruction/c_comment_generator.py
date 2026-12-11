"""Ghidra decompile ciktisina akilli yorumlar ekler.

Decompile edilmis C dosyalarini alir, fonksiyon metadata'si (functions.json),
string referanslari (strings.json), cagri grafigi (call_graph.json) ve
algoritma tespit sonuclariyla (c_algorithm_id) zenginlestirilmis yorumlar uretir.

Yorum tipleri:
1. Function Header Block -- Doxygen-benzeri fonksiyon baslik yorumu
2. System Call Annotations -- malloc, memcpy, open gibi bilinen cagrilara aciklama
3. Vulnerability Annotations -- strcpy, gets, sprintf gibi tehlikeli kullanima uyari
4. Control Flow Annotations -- state machine, infinite loop, switch/case aciklamasi
5. Algorithm Labels -- c_algorithm_id sonuclarindan algoritma etiketleri
"""

from __future__ import annotations

import json
import logging
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from karadul.config import CPU_PERF_CORES, Config
from karadul.core import yerel_ad_olcumu as _yerel_ad
from karadul.reconstruction.c_algorithm_id import (
    CRYPTO_APIS,
    FUNC_NAME_PATTERN,
    FUNC_PARAMS_PATTERN,
    FUNC_RETURN_TYPE_PATTERN,
    AlgorithmMatch,
    describe_algorithm,
)

logger = logging.getLogger(__name__)


#: OP-1 bulgusu (B2I2 kapsama aldı): satır sonundaki blok yorum (``/* OPAQUE_PRED … */``,
#: ``/* DECRYPTED … */``) mantık yorumunun ileri bakış penceresini doldurur. Bayrak
#: ``binary_reconstruction.yorum_penceresi_yorumsuz`` (öntanım kapalı; alan yamayla gelir:
#: ``yamalar/B2I2__config.py.patch``) açıkken pencere blok yorumlar çıkarılarak kurulur.
YORUM_PENCERESI_ALANI = "yorum_penceresi_yorumsuz"
#: Mantık yorumunun ileri bakış penceresi (karakter; ``_check_logic_pattern``'a giden metin).
MANTIK_PENCERESI = 500
#: Yorumsuz pencere kurulurken çıkarılacak yorumlar için okunan ek pay (``_lookahead``'inki gibi).
YORUM_PAYI = 4000
_BLOK_YORUM_RE = re.compile(r"/\*.*?\*/", re.S)


def yorum_penceresi_yorumsuz(config: Any) -> bool:
    """OP-1: ``binary_reconstruction.yorum_penceresi_yorumsuz`` (alan yoksa / bool değilse kapalı)."""
    deger = getattr(getattr(config, "binary_reconstruction", None), YORUM_PENCERESI_ALANI, False)
    return deger is True


def yorumsuz_pencere(content: str, baslangic: int, genislik: int = MANTIK_PENCERESI) -> str:
    """``content[baslangic:]``'tan blok yorumları (``/* … */``) çıkarılmış ilk ``genislik`` karakter."""
    return _BLOK_YORUM_RE.sub("", content[baslangic:baslangic + genislik + YORUM_PAYI])[:genislik]


def _b2i_yerel_acik(config: Any) -> bool:
    """B2I2: c_namer'ın yerel ad kuralı (``b2a`` / ``b2b``) açık mı (``b2i_kurallari``; öntanım boş)."""
    from karadul.reconstruction.c_namer import B2I_YEREL_KURALLARI, b2i_kurallari
    return bool(b2i_kurallari(config) & B2I_YEREL_KURALLARI)


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------

@dataclass
class CCommentResult:
    """Yorum ekleme sonucu.

    Attributes:
        success: Islem basarili mi.
        output_files: Olusturulan cikti dosyalari.
        total_comments_added: Toplam eklenen yorum sayisi.
        function_headers: Eklenen fonksiyon baslik yorumu sayisi.
        syscall_annotations: Eklenen sistem cagri yorumu sayisi.
        vulnerability_warnings: Eklenen guvenlik uyarisi sayisi.
        algorithm_labels: Eklenen algoritma etiketi sayisi.
        control_flow_annotations: Eklenen kontrol akisi yorumu sayisi.
        logic_comments: Eklenen mantik/blok seviyesi yorum sayisi.
        computation_annotations: Eklenen Computation Recovery yorumu sayisi.
        errors: Hata mesajlari.
    """

    success: bool
    output_files: list[Path] = field(default_factory=list)
    total_comments_added: int = 0
    function_headers: int = 0
    syscall_annotations: int = 0
    vulnerability_warnings: int = 0
    algorithm_labels: int = 0
    control_flow_annotations: int = 0
    logic_comments: int = 0
    computation_annotations: int = 0
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "success": self.success,
            "output_files": [str(p) for p in self.output_files],
            "total_comments_added": self.total_comments_added,
            "function_headers": self.function_headers,
            "syscall_annotations": self.syscall_annotations,
            "vulnerability_warnings": self.vulnerability_warnings,
            "algorithm_labels": self.algorithm_labels,
            "control_flow_annotations": self.control_flow_annotations,
            "logic_comments": self.logic_comments,
            "computation_annotations": self.computation_annotations,
            "errors": self.errors,
        }


# ---------------------------------------------------------------------------
# Sistem cagrisi dokumantasyonu (100+ girdi)
# ---------------------------------------------------------------------------

SYSCALL_DOCS: dict[str, str] = {
    # Bellek yonetimi
    "malloc": "allocates {arg0} bytes on heap",
    "calloc": "allocates {arg0}*{arg1} zero-initialized bytes",
    "realloc": "resizes allocation to {arg1} bytes",
    "free": "releases heap allocation",
    "mmap": "maps {arg1} bytes of memory (prot={arg2})",
    "munmap": "unmaps {arg1} bytes of memory",
    "mprotect": "changes memory protection on {arg1} bytes (prot={arg2})",
    "mlock": "locks {arg1} bytes in physical memory",
    "munlock": "unlocks {arg1} bytes from physical memory",
    "brk": "adjusts program break (heap end)",
    "sbrk": "increments program break by {arg0} bytes",
    "posix_memalign": "allocates {arg2} bytes aligned to {arg1}",
    "valloc": "allocates {arg0} bytes page-aligned",
    # String islemleri
    "memcpy": "copies {arg2} bytes from src to dest",
    "memmove": "copies {arg2} bytes (overlap-safe)",
    "memset": "fills {arg2} bytes with value {arg1}",
    "memcmp": "compares {arg2} bytes of memory",
    "strcmp": "compares two strings, returns 0 if equal",
    "strncmp": "compares up to {arg2} chars of two strings",
    "strcpy": "copies string to dest (UNSAFE: no bounds check)",
    "strncpy": "copies up to {arg2} chars to dest",
    "strcat": "appends string to dest (UNSAFE: no bounds check)",
    "strncat": "appends up to {arg2} chars to dest",
    "strlen": "returns length of null-terminated string",
    "strnlen": "returns length of string, max {arg1}",
    "strchr": "finds first occurrence of char in string",
    "strrchr": "finds last occurrence of char in string",
    "strstr": "finds first occurrence of substring",
    "strtok": "tokenizes string by delimiters",
    "strtok_r": "tokenizes string (thread-safe)",
    "strdup": "duplicates string (malloc + strcpy)",
    "strndup": "duplicates up to {arg1} chars of string",
    "strerror": "returns error message string",
    "strtol": "converts string to long integer",
    "strtoul": "converts string to unsigned long",
    "strtod": "converts string to double",
    "atoi": "converts string to integer",
    "atol": "converts string to long",
    "atof": "converts string to float",
    # Dosya islemleri
    "open": "opens file descriptor",
    "close": "closes file descriptor",
    "read": "reads up to {arg2} bytes into buffer",
    "write": "writes {arg2} bytes from buffer",
    "lseek": "seeks to offset {arg1} in file",
    "fopen": "opens file stream",
    "fclose": "closes file stream",
    "fread": "reads {arg2}*{arg1} bytes from stream",
    "fwrite": "writes {arg2}*{arg1} bytes to stream",
    "fgets": "reads line from stream (max {arg1} chars)",
    "fputs": "writes string to stream",
    "fprintf": "formatted write to stream",
    "fscanf": "formatted read from stream",
    "fseek": "seeks in file stream",
    "ftell": "returns current position in stream",
    "rewind": "resets stream position to beginning",
    "fflush": "flushes stream buffer",
    "feof": "checks end-of-file indicator",
    "ferror": "checks stream error indicator",
    "fileno": "returns file descriptor from stream",
    "fdopen": "creates stream from file descriptor",
    "dup": "duplicates file descriptor",
    "dup2": "duplicates fd to specific number",
    "stat": "gets file status/metadata",
    "fstat": "gets file status from fd",
    "lstat": "gets symlink status",
    "access": "checks file permissions",
    "chmod": "changes file permissions",
    "chown": "changes file ownership",
    "unlink": "deletes file",
    "rename": "renames file",
    "mkdir": "creates directory",
    "rmdir": "removes empty directory",
    "opendir": "opens directory stream",
    "readdir": "reads next directory entry",
    "closedir": "closes directory stream",
    "truncate": "truncates file to {arg1} bytes",
    "ftruncate": "truncates fd to {arg1} bytes",
    "fsync": "synchronizes file to disk",
    "link": "creates hard link",
    "symlink": "creates symbolic link",
    "readlink": "reads symbolic link target",
    "realpath": "resolves to absolute path",
    "getcwd": "gets current working directory",
    "chdir": "changes working directory",
    # Ag islemleri
    "socket": "creates network socket (domain={arg0}, type={arg1})",
    "connect": "connects socket to remote address",
    "bind": "binds socket to local address",
    "listen": "marks socket as passive listener (backlog={arg1})",
    "accept": "accepts incoming connection",
    "send": "sends {arg2} bytes on connected socket",
    "recv": "receives up to {arg2} bytes from socket",
    "sendto": "sends {arg2} bytes to specified address",
    "recvfrom": "receives up to {arg3} bytes with source address",
    "sendmsg": "sends message on socket",
    "recvmsg": "receives message from socket",
    "setsockopt": "sets socket option",
    "getsockopt": "gets socket option",
    "shutdown": "shuts down socket (how={arg1})",
    "getaddrinfo": "resolves hostname to address",
    "freeaddrinfo": "frees address info",
    "gethostbyname": "resolves hostname (deprecated)",
    "gethostbyaddr": "reverse DNS lookup (deprecated)",
    "inet_pton": "converts address string to binary",
    "inet_ntop": "converts binary address to string",
    "htons": "converts short to network byte order",
    "htonl": "converts long to network byte order",
    "ntohs": "converts short from network byte order",
    "ntohl": "converts long from network byte order",
    "select": "monitors multiple fds for activity",
    "poll": "monitors multiple fds (poll-based)",
    "epoll_create": "creates epoll instance",
    "epoll_ctl": "modifies epoll interest list",
    "epoll_wait": "waits for epoll events",
    "kqueue": "creates kqueue instance (BSD/macOS)",
    "kevent": "registers/receives kqueue events",
    # Surec islemleri
    "fork": "creates child process",
    "vfork": "creates child process (shares memory)",
    "exec": "replaces process image",
    "execve": "replaces process image with args+env",
    "execvp": "replaces process (searches PATH)",
    "wait": "waits for child process",
    "waitpid": "waits for specific child process",
    "exit": "terminates process with status {arg0}",
    "_exit": "terminates process immediately",
    "abort": "terminates with SIGABRT",
    "kill": "sends signal {arg1} to process {arg0}",
    "raise": "sends signal to self",
    "signal": "sets signal handler",
    "sigaction": "sets signal handler (extended)",
    "getpid": "returns current process ID",
    "getppid": "returns parent process ID",
    "getuid": "returns user ID",
    "geteuid": "returns effective user ID",
    "setuid": "sets user ID",
    "seteuid": "sets effective user ID",
    "getgid": "returns group ID",
    "setgid": "sets group ID",
    # Thread islemleri
    "pthread_create": "creates new thread",
    "pthread_join": "waits for thread completion",
    "pthread_detach": "detaches thread",
    "pthread_exit": "terminates calling thread",
    "pthread_mutex_init": "initializes mutex",
    "pthread_mutex_lock": "locks mutex",
    "pthread_mutex_unlock": "unlocks mutex",
    "pthread_mutex_destroy": "destroys mutex",
    "pthread_cond_init": "initializes condition variable",
    "pthread_cond_wait": "waits on condition variable",
    "pthread_cond_signal": "signals condition variable",
    "pthread_cond_broadcast": "broadcasts condition variable",
    "pthread_rwlock_init": "initializes read-write lock",
    "pthread_rwlock_rdlock": "acquires read lock",
    "pthread_rwlock_wrlock": "acquires write lock",
    "pthread_rwlock_unlock": "unlocks read-write lock",
    # System
    "system": "executes shell command (DANGEROUS if input unsanitized)",
    "popen": "opens pipe to shell command",
    "pclose": "closes pipe",
    "getenv": "reads environment variable",
    "setenv": "sets environment variable",
    "unsetenv": "unsets environment variable",
    "ioctl": "device control operation",
    "fcntl": "file descriptor control",
    "ptrace": "process trace/debug control",
    "sysctl": "kernel parameter query",
    "dlopen": "loads dynamic library",
    "dlsym": "looks up symbol in dynamic library",
    "dlclose": "unloads dynamic library",
    "dlerror": "returns dynamic linker error",
    # I/O multiplexing / async
    "pipe": "creates pipe (fd pair)",
    "pipe2": "creates pipe with flags",
    "socketpair": "creates connected socket pair",
    "eventfd": "creates event file descriptor",
    "timerfd_create": "creates timer file descriptor",
    "signalfd": "creates signal file descriptor",
    # Time
    "time": "returns current time (seconds since epoch)",
    "gettimeofday": "returns current time (microseconds)",
    "clock_gettime": "returns high-resolution time",
    "sleep": "suspends for {arg0} seconds",
    "usleep": "suspends for {arg0} microseconds",
    "nanosleep": "suspends for specified nanoseconds",
    # Formatted I/O
    "printf": "formatted output to stdout",
    "sprintf": "formatted output to string (UNSAFE: no bounds check)",
    "snprintf": "formatted output to string (max {arg1} chars)",
    "sscanf": "formatted input from string",
    "vprintf": "formatted output (va_list)",
    "vsnprintf": "formatted output to string (va_list, bounded)",
    # Misc
    "qsort": "sorts array of {arg1} elements",
    "bsearch": "binary search in sorted array",
    "rand": "returns pseudo-random number",
    "srand": "seeds random number generator",
    "arc4random": "returns cryptographic random number",
    "arc4random_buf": "fills buffer with random bytes",
    "assert": "assertion check (aborts on failure)",
    "setjmp": "saves execution context",
    "longjmp": "restores execution context (non-local jump)",
    # Apple / macOS specific
    "dispatch_async": "submits block to GCD queue",
    "dispatch_sync": "submits block synchronously to GCD queue",
    "dispatch_queue_create": "creates GCD dispatch queue",
    "dispatch_semaphore_create": "creates GCD semaphore",
    "dispatch_semaphore_wait": "waits on GCD semaphore",
    "dispatch_semaphore_signal": "signals GCD semaphore",
    "objc_msgSend": "Objective-C message send",
    "objc_getClass": "looks up Objective-C class",
    "NSLog": "Objective-C formatted logging",
    "CFRelease": "releases Core Foundation object",
    "CFRetain": "retains Core Foundation object",
}


# ---------------------------------------------------------------------------
# Guvenlik uyari pattern'leri
# ---------------------------------------------------------------------------

VULN_PATTERNS: list[dict[str, str]] = [
    {
        "pattern": r"\bstrcpy\s*\(",
        "warning": "VULN: Buffer overflow - use strncpy or strlcpy instead",
        "severity": "HIGH",
    },
    {
        "pattern": r"\bstrcat\s*\(",
        "warning": "VULN: Buffer overflow - use strncat or strlcat instead",
        "severity": "HIGH",
    },
    {
        "pattern": r"\bsprintf\s*\(",
        "warning": "VULN: Format string / buffer overflow - use snprintf instead",
        "severity": "HIGH",
    },
    {
        "pattern": r"\bgets\s*\(",
        "warning": "VULN: Unbounded read - use fgets instead (gets is removed in C11)",
        "severity": "CRITICAL",
    },
    {
        "pattern": r"\bscanf\s*\(\s*\"[^\"]*%s",
        "warning": "VULN: Unbounded string read - use width specifier (e.g. %255s)",
        "severity": "HIGH",
    },
    {
        "pattern": r"\bsystem\s*\(",
        "warning": "VULN: Command injection risk if argument from user input",
        "severity": "HIGH",
    },
    {
        "pattern": r"\bpopen\s*\(",
        "warning": "VULN: Command injection risk if argument from user input",
        "severity": "HIGH",
    },
    {
        "pattern": r"\bexecvp?\s*\(",
        "warning": "WARNING: Process execution - verify arguments are sanitized",
        "severity": "MEDIUM",
    },
    {
        "pattern": r"\bfree\s*\([^)]+\).*\bfree\s*\(",
        "warning": "VULN: Possible double-free",
        "severity": "HIGH",
    },
    {
        "pattern": r"\bprintf\s*\(\s*[a-zA-Z_]\w*\s*\)",
        "warning": "VULN: Format string - use printf(\"%s\", var) instead",
        "severity": "HIGH",
    },
    {
        "pattern": r"\bvsprintf\s*\(",
        "warning": "VULN: Unbounded formatted write - use vsnprintf instead",
        "severity": "HIGH",
    },
    {
        "pattern": r"\batoi\s*\(",
        "warning": "WARNING: No error checking - use strtol for robust parsing",
        "severity": "LOW",
    },
    {
        "pattern": r"\bstrtok\s*\(",
        "warning": "WARNING: Not thread-safe - use strtok_r in multi-threaded code",
        "severity": "LOW",
    },
    {
        "pattern": r"\bptrace\s*\(",
        "warning": "SECURITY: Process tracing / anti-debug mechanism",
        "severity": "MEDIUM",
    },
    {
        "pattern": r"\bmprotect\s*\(.*PROT_EXEC",
        "warning": "SECURITY: Making memory executable - possible code injection",
        "severity": "HIGH",
    },
    {
        "pattern": r"\bmmap\s*\(.*PROT_EXEC",
        "warning": "SECURITY: Mapping executable memory",
        "severity": "MEDIUM",
    },
    {
        "pattern": r"\bsetuid\s*\(\s*0\s*\)",
        "warning": "SECURITY: Attempting to set UID to root",
        "severity": "HIGH",
    },
    {
        "pattern": r"\bchmod\s*\([^,]+,\s*0?777\s*\)",
        "warning": "SECURITY: Setting world-writable permissions",
        "severity": "MEDIUM",
    },
    {
        "pattern": r"open\s*\([^,]*(?:/etc/passwd|/etc/shadow)",
        "warning": "SECURITY: Accessing system password/shadow file",
        "severity": "HIGH",
    },
    {
        "pattern": r"\beval\s*\(|\bexecve?\s*\(",
        "warning": "WARNING: Dynamic code execution",
        "severity": "MEDIUM",
    },
    {
        "pattern": r"\bsignal\s*\(\s*SIG(?:SEGV|BUS|ILL)\s*,\s*SIG_IGN",
        "warning": "WARNING: Ignoring critical signal - may mask crashes",
        "severity": "MEDIUM",
    },
    {
        "pattern": r"\balloca\s*\(",
        "warning": "WARNING: Stack allocation - may cause stack overflow for large sizes",
        "severity": "MEDIUM",
    },
    {
        "pattern": r"\bmemcpy\s*\([^;]*\bstrlen\b",
        "warning": "WARNING: memcpy with strlen - check for off-by-one (null terminator)",
        "severity": "LOW",
    },
]

# Regex'leri onceden derle
_VULN_COMPILED: list[tuple[re.Pattern, str, str]] = [
    (re.compile(v["pattern"]), v["warning"], v["severity"])
    for v in VULN_PATTERNS
]


# ---------------------------------------------------------------------------
# Kontrol akisi pattern'leri
# ---------------------------------------------------------------------------

CONTROL_FLOW_PATTERNS: list[dict[str, Any]] = [
    {
        "pattern": re.compile(r"while\s*\(\s*(?:1|true|TRUE)\s*\)"),
        "comment": "Infinite loop - likely event/main loop",
    },
    {
        "pattern": re.compile(r"for\s*\(\s*;\s*;\s*\)"),
        "comment": "Infinite loop (for(;;)) - likely event/main loop",
    },
    {
        "pattern": re.compile(r"switch\s*\(\s*(\w+)\s*\)"),
        "comment_fn": lambda m, body: _describe_switch(m.group(1), body),
    },
    {
        "pattern": re.compile(r"goto\s+(\w+)"),
        "comment": "Uses goto - check for error cleanup pattern",
    },
    {
        "pattern": re.compile(r"if\s*\(\s*\w+\s*(?:==|!=)\s*NULL\s*\)"),
        "comment": "NULL pointer check",
    },
    {
        "pattern": re.compile(r"assert\s*\("),
        "comment": "Debug assertion - removed in release builds",
    },
    {
        "pattern": re.compile(
            r"(?:pthread_mutex_lock|dispatch_semaphore_wait|OSSpinLockLock)\s*\("
        ),
        "comment": "Synchronization point - thread safety",
    },
    {
        "pattern": re.compile(r"setjmp\s*\("),
        "comment": "Non-local jump setup - C exception handling mechanism",
    },
    {
        "pattern": re.compile(r"longjmp\s*\("),
        "comment": "Non-local jump - unwinding to setjmp point",
    },
]


def _describe_switch(var_name: str, body: str) -> str:
    """switch statement'in case sayisini sayarak aciklama uret."""
    case_count = len(re.findall(r"\bcase\s+", body))
    if case_count > 5:
        return f"State machine with {case_count} states on '{var_name}' - likely protocol/command handler"
    elif case_count > 0:
        return f"Switch on '{var_name}' with {case_count} cases"
    return f"Switch on '{var_name}'"


# ---------------------------------------------------------------------------
# Mantik/blok seviyesi yorum pattern'leri (Logic Comments)
# ---------------------------------------------------------------------------
# Bu pattern'ler decompile edilmis C kodundaki mantiksal bloklari tanir
# ve ne yaptiklarina dair kisa aciklama uretir.
# Oncelik: en spesifik pattern once kontrol edilir.

LOGIC_COMMENT_PATTERNS: list[dict[str, Any]] = [
    # ---- Error check: return on negative/failure ----
    {
        "pattern": re.compile(
            r"if\s*\(\s*(\w+)\s*<\s*0\s*\)\s*\{?"
        ),
        "comment_fn": lambda m, ctx: _logic_error_return(m, ctx),
        "category": "error_check",
    },
    # ---- Error check: return on nonzero (errno style) ----
    {
        "pattern": re.compile(
            r"if\s*\(\s*(\w+)\s*!=\s*0\s*\)\s*\{?"
        ),
        "comment_fn": lambda m, ctx: _logic_nonzero_check(m, ctx),
        "category": "error_check",
    },
    # ---- NULL pointer check (more specific than control flow) ----
    {
        "pattern": re.compile(
            r"if\s*\(\s*(\w+)\s*==\s*(?:NULL|0|0x0|\(\s*void\s*\*\s*\)\s*0)\s*\)"
        ),
        "comment_fn": lambda m, ctx: _logic_null_check(m, ctx),
        "category": "null_check",
    },
    # ---- NULL pointer check (negated form) ----
    {
        "pattern": re.compile(
            r"if\s*\(\s*(\w+)\s*!=\s*(?:NULL|0|0x0|\(\s*void\s*\*\s*\)\s*0)\s*\)"
        ),
        "comment": "non-null check: proceed if valid",
        "category": "null_check",
    },
    # ---- Bounds check ----
    {
        "pattern": re.compile(
            r"if\s*\(\s*(\w+)\s*(?:>=|>)\s*(\w+)\s*\)"
        ),
        "comment_fn": lambda m, ctx: _logic_bounds_check(m, ctx),
        "category": "bounds_check",
    },
    # ---- Counted for-loop ----
    {
        "pattern": re.compile(
            r"for\s*\(\s*(\w+)\s*=\s*0\s*;\s*\1\s*<\s*(\w+)\s*;\s*\1\s*(?:\+\+|\+=\s*1)\s*\)"
        ),
        "comment_fn": lambda m, ctx: f"iterate over {_format_iter_bound(m.group(2))}",
        "category": "loop",
    },
    # ---- Counted for-loop (nonzero start) ----
    {
        "pattern": re.compile(
            r"for\s*\(\s*(\w+)\s*=\s*(\w+)\s*;\s*\1\s*<\s*(\w+)\s*;\s*\1\s*(?:\+\+|\+=\s*1)\s*\)"
        ),
        "comment_fn": lambda m, ctx: (
            f"iterate from {m.group(2)} to {m.group(3)}"
        ),
        "category": "loop",
    },
    # ---- Reverse for-loop (countdown) ----
    {
        "pattern": re.compile(
            r"for\s*\(\s*(\w+)\s*=\s*(\w+)\s*;\s*(?:\1\s*>=?\s*0|\1\s*!=\s*0)\s*;\s*\1\s*--\s*\)"
        ),
        "comment": "reverse iteration (countdown)",
        "category": "loop",
    },
    # ---- while-break loop ----
    {
        "pattern": re.compile(
            r"while\s*\(\s*(?:1|true|TRUE)\s*\)\s*\{"
        ),
        "comment_fn": lambda m, ctx: _logic_while_break(m, ctx),
        "category": "loop",
    },
    # ---- do-while loop ----
    {
        "pattern": re.compile(
            r"do\s*\{"
        ),
        "comment": "do-while: execute at least once",
        "category": "loop",
    },
    # ---- Memory allocation + null check combo ----
    {
        "pattern": re.compile(
            r"(\w+)\s*=\s*(?:malloc|calloc|realloc)\s*\("
        ),
        "comment_fn": lambda m, ctx: _logic_alloc_pattern(m, ctx),
        "category": "memory",
    },
    # ---- free() release ----
    {
        "pattern": re.compile(
            r"free\s*\(\s*(\w+)\s*\)\s*;"
        ),
        "comment_fn": lambda m, ctx: f"release {m.group(1)}",
        "category": "memory",
    },
    # ---- memcpy with readable args ----
    {
        "pattern": re.compile(
            r"memcpy\s*\(\s*(\w+)\s*,\s*(\w+)\s*,\s*(\w+)\s*\)"
        ),
        "comment_fn": lambda m, ctx: (
            f"copy {_format_iter_bound(m.group(3))} bytes"
            f" from {m.group(2)} to {m.group(1)}"
        ),
        "category": "memory",
    },
    # ---- memset (zero-init pattern) ----
    {
        "pattern": re.compile(
            r"memset\s*\(\s*(\w+)\s*,\s*0\s*,\s*(\w+)\s*\)"
        ),
        "comment_fn": lambda m, ctx: (
            f"zero-initialize {_format_iter_bound(m.group(2))} bytes"
            f" of {m.group(1)}"
        ),
        "category": "memory",
    },
    # ---- strcmp comparison ----
    {
        "pattern": re.compile(
            r"strcmp\s*\(\s*(\w+)\s*,\s*([^)]+)\s*\)"
        ),
        "comment_fn": lambda m, ctx: _logic_strcmp(m, ctx),
        "category": "string_op",
    },
    # ---- strncmp comparison ----
    {
        "pattern": re.compile(
            r"strncmp\s*\(\s*(\w+)\s*,\s*([^,]+)\s*,\s*(\w+)\s*\)"
        ),
        "comment_fn": lambda m, ctx: (
            f"compare first {m.group(3)} chars of {m.group(1)}"
        ),
        "category": "string_op",
    },
    # ---- switch dispatch ----
    {
        "pattern": re.compile(
            r"switch\s*\(\s*(\w+)\s*\)\s*\{"
        ),
        "comment_fn": lambda m, ctx: f"dispatch on {m.group(1)}",
        "category": "dispatch",
    },
    # ---- Return value / early return ----
    {
        "pattern": re.compile(
            r"if\s*\([^)]+\)\s*\{\s*return\s+(-?\d+|NULL|0x[0-9a-fA-F]+)\s*;"
        ),
        "comment_fn": lambda m, ctx: _logic_early_return(m, ctx),
        "category": "early_return",
    },
    # ---- Cleanup-goto pattern ----
    {
        "pattern": re.compile(
            r"goto\s+(err|error|fail|cleanup|done|out|bail)\w*\s*;"
        ),
        "comment_fn": lambda m, ctx: (
            "jump to cleanup" if m.group(1) == "cleanup"
            else f"jump to {m.group(1)} cleanup"
        ),
        "category": "error_cleanup",
    },
    # ---- Cleanup label ----
    {
        "pattern": re.compile(
            r"^(err|error|fail|cleanup|done|out|bail)\w*\s*:"
        ),
        "comment": "error/cleanup path",
        "category": "error_cleanup",
    },
    # ---- open() file ----
    {
        "pattern": re.compile(
            r"open\s*\(\s*([^,]+)\s*,\s*([^)]+)\s*\)"
        ),
        "comment_fn": lambda m, ctx: _logic_open(m, ctx),
        "category": "file_io",
    },
    # ---- socket() create ----
    {
        "pattern": re.compile(
            r"socket\s*\(\s*(AF_\w+|PF_\w+|\d+)\s*,"
        ),
        "comment_fn": lambda m, ctx: _logic_socket(m, ctx),
        "category": "network",
    },
    # ---- pthread_mutex_lock ----
    {
        "pattern": re.compile(
            r"pthread_mutex_lock\s*\(\s*&?\s*(\w+)\s*\)"
        ),
        "comment_fn": lambda m, ctx: f"acquire lock {m.group(1)}",
        "category": "sync",
    },
    # ---- pthread_mutex_unlock ----
    {
        "pattern": re.compile(
            r"pthread_mutex_unlock\s*\(\s*&?\s*(\w+)\s*\)"
        ),
        "comment_fn": lambda m, ctx: f"release lock {m.group(1)}",
        "category": "sync",
    },
    # ---- Bit manipulation ----
    {
        "pattern": re.compile(
            r"(\w+)\s*(?:&=|&)\s*(?:~\s*)?(?:0x[0-9a-fA-F]+|\d+)"
        ),
        "comment_fn": lambda m, ctx: _logic_bitmask(m, ctx),
        "category": "bitwise",
    },
    # ---- sizeof usage (struct/buffer size) ----
    {
        "pattern": re.compile(
            r"sizeof\s*\(\s*(\w+)\s*\)"
        ),
        # sizeof is often part of malloc/memcpy; no standalone comment needed
        # This is intentionally left without comment to avoid over-commenting
        "comment": "",
        "category": "skip",
    },
]

# Compile logic patterns
_LOGIC_COMPILED: list[tuple[re.Pattern, Any, str]] = []
for _lp in LOGIC_COMMENT_PATTERNS:
    if _lp.get("category") == "skip":
        continue
    _LOGIC_COMPILED.append(
        (_lp["pattern"], _lp.get("comment_fn") or _lp.get("comment", ""), _lp["category"])
    )


def _format_iter_bound(bound: str) -> str:
    """Loop sinir degerini okunabilir formata donustur."""
    # Hex literal
    hex_match = re.match(r"^0x([0-9a-fA-F]+)$", bound)
    if hex_match:
        try:
            decimal = int(hex_match.group(1), 16)
            return f"{decimal} ({bound})"
        except ValueError:
            pass
    return bound


_GHIDRA_WARNING_RE = re.compile(r"/\*\s*(?:WARNING:|DISPLAY WARNING)[^*]{0,5000}\*/")


def _lookahead(ctx: str, start: int, width: int) -> str:
    """``ctx[start:]`` metninin ilk ``width`` karakteri; decompiler uyarıları sayılmaz."""
    return _GHIDRA_WARNING_RE.sub("", ctx[start:start + width + 4000])[:width]


def _logic_error_return(m: re.Match, ctx: str) -> str:
    """if (x < 0) pattern'inin return icerip icermedigine bak."""
    # Satirdan sonraki birkaç satira bak
    rest = _lookahead(ctx, m.end(), 200)
    if re.search(r"return\s+(-1|0|NULL|false)", rest[:150]):
        return f"error check: return on {m.group(1)} failure"
    return f"check {m.group(1)} for negative value"


def _logic_nonzero_check(m: re.Match, ctx: str) -> str:
    """if (x != 0) pattern'i -- errno style error check."""
    rest = _lookahead(ctx, m.end(), 200)
    if re.search(r"return\s+(-1|0|NULL|false)|goto\s+\w+", rest[:150]):
        return f"error check: handle {m.group(1)} != 0"
    return ""


def _logic_null_check(m: re.Match, ctx: str) -> str:
    """if (ptr == NULL) pattern'inin hangi path'e gittigine bak."""
    var = m.group(1)
    rest = _lookahead(ctx, m.end(), 200)
    if re.search(r"return\s+(-1|0|NULL|false)", rest[:150]):
        return f"null check: return on {var} == NULL"
    if re.search(r"goto\s+\w+", rest[:150]):
        return f"null check: {var} -- jump to cleanup"
    if re.search(r"free\s*\(|exit\s*\(|abort\s*\(", rest[:150]):
        return f"null check: {var} -- abort/cleanup"
    return f"null check on {var}"


def _logic_while_break(m: re.Match, ctx: str) -> str:
    """while(1) icerisinde break kosulunu bul."""
    rest = _lookahead(ctx, m.end(), 500)
    break_match = re.search(r"if\s*\(\s*([^)]{1,40})\s*\)\s*(?:\{?\s*break|break)", rest)
    if break_match:
        cond = break_match.group(1).strip()
        if len(cond) <= 30:
            return f"loop until {cond}"
    return "event/main loop"


def _logic_alloc_pattern(m: re.Match, ctx: str) -> str:
    """malloc/calloc sonrasi null check varsa 'allocate + check' yaz."""
    var = m.group(1)
    rest = _lookahead(ctx, m.end(), 200)
    if re.search(rf"if\s*\(\s*{re.escape(var)}\s*==\s*(?:NULL|0)", rest):
        return f"allocate memory for {var} (checked)"
    return f"allocate memory for {var}"


def _logic_strcmp(m: re.Match, ctx: str) -> str:
    """strcmp sonucuna gore karsilastirilan degeri yaz."""
    arg2 = m.group(2).strip().strip('"')
    if len(arg2) <= 25:
        return f'compare {m.group(1)} with "{arg2}"'
    return f"compare strings"


def _logic_early_return(m: re.Match, ctx: str) -> str:
    """Early return degerine gore anlam cikar."""
    retval = m.group(1)
    if retval in ("-1", "NULL", "0x0"):
        return "early return on failure"
    if retval == "0":
        return "early return on success"
    return f"early return ({retval})"


def _logic_open(m: re.Match, ctx: str) -> str:
    """open() cagrisinin flag'lerine bak."""
    flags = m.group(2).strip()
    if "O_RDONLY" in flags or "0" == flags.strip():
        return "open file for reading"
    if "O_WRONLY" in flags:
        return "open file for writing"
    if "O_RDWR" in flags:
        return "open file for read/write"
    if "O_CREAT" in flags:
        return "open/create file"
    return "open file"


def _logic_socket(m: re.Match, ctx: str) -> str:
    """socket() domain'ine gore aciklama uret."""
    domain = m.group(1)
    if "INET6" in domain:
        return "create IPv6 network socket"
    if "INET" in domain:
        return "create network socket"
    if "UNIX" in domain or "LOCAL" in domain:
        return "create unix domain socket"
    return "create socket"


def _logic_bitmask(m: re.Match, ctx: str) -> str:
    """Bit maskeleme islemlerini tani.

    Sadece &= veya & ~ gibi flag islemleri icin yorum uret.
    Normal aritmetik islemleri (a + b, x * y) filtrelenir.
    """
    line = ctx[m.start():m.end()]
    if "&=" in line:
        if "~" in line:
            return "clear bit flag"
        return "mask bits"
    # Standalone & (non-assignment) -- genellikle karsilastirma icinde
    return ""


def _logic_bounds_check(m: re.Match, ctx: str) -> str:
    """Bounds check: if (x >= limit) veya if (x > limit)."""
    var = m.group(1)
    bound = m.group(2)
    rest = _lookahead(ctx, m.end(), 150)
    if re.search(r"return|goto|break", rest[:100]):
        return f"bounds check: {var} against {bound}"
    return ""


# ---------------------------------------------------------------------------
# Fonksiyon regex'i (Ghidra decompile ciktisi)
# ---------------------------------------------------------------------------

# Ghidra formati: "{" genellikle AYRI satirda olur:
#   void FUN_100001e40(void)
#
#   {
# Bu yuzden regex'te "{" zorunlu degil. Fonksiyon imzasini yakalar,
# ardindan _is_function_def() ile sonraki satirlarda "{" kontrol edilir.
#
# KR-2: dönüş tipi herhangi bir tanımlayıcı (tek tanım c_algorithm_id.FUNC_RETURN_TYPE_PATTERN).
# Eski sabit tip listesi tip kurtarma sonrası uint64_t / int32_t / uint8_t dönen işlevleri
# bulamıyordu (sqlite3'te 1 144 işlevin 135'i); algoritma yorumu ve belge bloğu yazılmıyordu.
_FUNC_SIG_RE = re.compile(
    r"^" + FUNC_RETURN_TYPE_PATTERN + FUNC_NAME_PATTERN + r"\s*" + FUNC_PARAMS_PATTERN + r"\s*\{?",
    re.MULTILINE,
)

# Eski alias -- eskiden { ayni satirda zorunluydu, artik opsiyonel.
_FUNC_RE = _FUNC_SIG_RE

# KR-2: Ghidra uzun imzayı böler: dönüş tipi ayrı satırda ("int32_t\nFUN_…(…)") ya da parametre
# listesi sonraki satırlara taşar. İmza en çok bu kadar satıra yayılabilir.
_SIG_MAX_LINES: int = 32
# Ad ile "(" arasında satır sonu olabilir (KR-2 ek kayıt 3: Ghidra "ulong uzun_ad\n   (EC_GROUP *…").
_SIG_MULTI_RE = re.compile(
    r"^" + FUNC_RETURN_TYPE_PATTERN + FUNC_NAME_PATTERN + r"\s*" + FUNC_PARAMS_PATTERN,
)


def _match_signature(lines: list[str], i: int) -> tuple[str, str, int] | None:
    """``lines[i]``'de başlayan işlev imzası: (ad, parametreler, imzanın son satırı) ya da None.

    Tek satırlık imza ``_FUNC_SIG_RE`` ile; ayrı satırdaki dönüş tipi ve satırlara bölünmüş
    parametre listesi en çok ``_SIG_MAX_LINES`` satırlık pencerede aranır. Gövdenin ``{``
    ile açıldığı ayrıca denetlenir (çağıran).
    """
    line = lines[i]
    match = _FUNC_SIG_RE.match(line)
    if match:
        return match.group(1), match.group(2), i
    # Pencere yalnız sütun 0'da tanımlayıcıyla başlayan ve satırda bitmeyen deyim değilken
    # kurulur (etiket "LAB_…:", prototip "…;" satırları elenir).
    if not line or not (line[0].isalpha() or line[0] == "_") or line.rstrip().endswith((";", ":")):
        return None
    window = "\n".join(lines[i:i + _SIG_MAX_LINES])
    match = _SIG_MULTI_RE.match(window)
    if not match:
        return None
    end = i + window.count("\n", 0, match.end())
    params = " ".join(part.strip() for part in match.group(2).split("\n"))
    return match.group(1), params, end


# ---------------------------------------------------------------------------
# Yorum metni temizleme -- yoruma yazılan HER metnin tek giriş noktası
# ---------------------------------------------------------------------------
# KISIT: C'de yorumlar iç içe geçmez. Blok yorumunun içine "*/" yazılırsa blok
# orada kapanır ve kalan satırlar koda sızar (ölçüm: 117/119 ikili, 6 721
# fonksiyon; imzadaki "/* was: param_2 */" belge bloğuna kopyalanıyordu).
# Yorum üreten bütün yollar _doc_block / _inline_comment / _line_comment
# üzerinden yazar; bunlar dışında yorum metni birleştiren kod OLMAMALI.

_EMBEDDED_COMMENT_RE = re.compile(r"/\*\s*(.*?)\s*\*/", re.DOTALL)


def _comment_safe(text: str) -> str:
    """Blok yorumunun İÇİNE yazılacak metinden yorum işaretlerini temizle.

    - Gömülü yorum, bilgisi kaybolmadan paranteze çevrilir:
      ``int count /* was: param_2 */`` -> ``int count (was: param_2)``
    - Tek kalan ``*/`` ve ``/*`` araya boşluk konarak etkisizleştirilir.

    Yorum işareti içermeyen metin AYNEN döner (kusursuz bloklar bayt bayt aynı).
    """
    if "/*" not in text and "*/" not in text:
        return text
    text = _EMBEDDED_COMMENT_RE.sub(lambda m: "(" + m.group(1) + ")", text)
    return text.replace("*/", "* /").replace("/*", "/ *")


def _doc_block(fields: list[str]) -> str:
    """Belge bloğunu (``/** ... */``) alanlardan kur; her alan temizlenir."""
    lines = ["/**"]
    lines.extend(" * " + _comment_safe(body) for body in fields)
    lines.append(" */")
    return "\n".join(lines)


def _inline_comment(indent: str, text: str) -> str:
    """Tek satırlık ``/* ... */`` yorumu; metin temizlenir."""
    return f"{indent}/* {_comment_safe(text)} */"


def _line_comment(text: str) -> str:
    """``//`` yorumu. Satır sonu ya da sondaki ters bölü yorumu sonraki KOD
    satırına taşırır (satır birleştirme); ikisi de etkisizleştirilir."""
    if "\n" in text or "\r" in text:
        text = " ".join(text.splitlines())
    if text.rstrip().endswith("\\"):
        text = text.rstrip() + " ."
    return "// " + text


# ---------------------------------------------------------------------------
# Üst veri indeksleri -- fonksiyonun KENDİ adresiyle arama
# ---------------------------------------------------------------------------
# KISIT: ad tek başına anahtar değildir. ELF'te thunk ile dış sembol aynı adı
# taşır (memcpy @00103ce0 ve memcpy @00135000); ada göre indeks son kaydı
# tutar ve belge bloğu öbür fonksiyonun adresini/boyutunu/çağıranlarını yazar
# (ölçüm: 119/119 ikili, 20 546 fonksiyon). Doğru anahtar, dosya başlığındaki
# "// Address:" satırıdır; Ghidra JSON'ları aynı adresi taşır.

_HEADER_ADDRESS_RE = re.compile(r"^// Address:\s+(\S+)\s*$")


def _norm_address(address: Any) -> str:
    """Adresi karşılaştırma anahtarına çevir ("0x00103CE0" == "00103ce0")."""
    if not isinstance(address, str):
        return ""
    addr = address.strip().lower()
    if addr.startswith("0x"):
        addr = addr[2:]
    if not addr:
        return ""
    return addr.lstrip("0") or "0"


def _record_address(record: Any) -> str:
    if not isinstance(record, dict):
        return ""
    return _norm_address(record.get("address") or record.get("entry_point"))


class _FunctionIndex(dict):
    """Fonksiyon üst verisi: ad -> kayıt (geriye uyum), ayrıca adres -> kayıt.

    ``name_count`` bir adın kaç fonksiyona ait olduğunu tutar; 1'den büyükse
    o adla arama yapılamaz.
    """

    def __init__(self, by_name: dict[str, Any] | None = None) -> None:
        super().__init__(by_name or {})
        self.by_address: dict[str, Any] = {}
        self.name_count: dict[str, int] = {}

    @classmethod
    def from_records(cls, functions: list[Any]) -> "_FunctionIndex":
        index = cls()
        for func in functions:
            if not (isinstance(func, dict) and "name" in func):
                continue
            name = func["name"]
            index[name] = func
            index.name_count[name] = index.name_count.get(name, 0) + 1
            addr = _record_address(func)
            if addr:
                # Aynı adres iki kayıtta ise ilki kalır (Ghidra bunu üretmez).
                index.by_address.setdefault(addr, func)
        return index

    @classmethod
    def of(cls, func_meta: Any) -> "_FunctionIndex":
        """Düz (ada göre) dict'i indekse sar; her ad tek fonksiyon sayılır."""
        if isinstance(func_meta, cls):
            return func_meta
        index = cls(func_meta if isinstance(func_meta, dict) else {})
        for name, record in index.items():
            index.name_count[name] = 1
            addr = _record_address(record)
            if addr:
                index.by_address.setdefault(addr, record)
        return index


class _CallGraphIndex(dict):
    """Çağrı grafiği: ad -> {callers, callees} (geriye uyum), ayrıca adres ->.

    ``addresses_by_name`` bir adın grafikte kaç ayrı adreste göründüğünü tutar.
    """

    def __init__(self, by_name: dict[str, Any] | None = None) -> None:
        super().__init__(by_name or {})
        self.by_address: dict[str, dict[str, list[str]]] = {}
        self.addresses_by_name: dict[str, set[str]] = {}

    @classmethod
    def of(cls, call_graph: Any) -> "_CallGraphIndex":
        if isinstance(call_graph, cls):
            return call_graph
        return cls(call_graph if isinstance(call_graph, dict) else {})


class _AlgorithmIndex(dict):
    """Algoritma eşleşmeleri: ad -> liste (geriye uyum), ayrıca ``by_address`` (KR-2)."""

    def __init__(self, by_name: dict[str, Any] | None = None) -> None:
        super().__init__(by_name or {})
        self.by_address: dict[str, list[Any]] = {}


_HEX_ADDRESS_RE = re.compile(r"[0-9a-f]+")


def _algo_address(algo: Any) -> str:
    """Eşleşmenin adres anahtarı ("unknown" ve onaltılık olmayanlar boş)."""
    addr = _norm_address(getattr(algo, "address", ""))
    return addr if _HEX_ADDRESS_RE.fullmatch(addr) else ""


def _algorithms_for(
    algo_index: dict[str, list[Any]],
    address: str,
    func_name: str,
    name_is_own: Any,
) -> list[Any]:
    """Bir işlevin algoritma eşleşmeleri (KR-2): önce KENDİ adresiyle.

    Adres dizinde yoksa ad yalnız bu işleve aitse (``name_is_own()``) adla; adla gelen
    eşleşmelerden adresi bilinen ve başka bir adreste olanlar alınmaz.
    """
    own = _norm_address(address)
    by_address = getattr(algo_index, "by_address", None) or {}
    if own and own in by_address:
        return list(by_address[own])
    if func_name not in algo_index or not name_is_own():
        return []
    return [
        a for a in algo_index[func_name]
        if not own or not _algo_address(a) or _algo_address(a) == own
    ]


def _name_is_own(
    key: str,
    own_address: str,
    functions: _FunctionIndex,
    graph: _CallGraphIndex,
) -> bool:
    """``key`` adı yalnız BU fonksiyona mı ait? (Ada göre aramanın ön koşulu.)

    Ad birden çok fonksiyona aitse ya da adın tek kaydı başka bir adresteyse
    ada göre gelen veri başka fonksiyonun olabilir: kullanılmaz (tahmin yok).
    Ad üst veride hiç yoksa belirsizlik kanıtı da yoktur; kullanılır.
    """
    if not key:
        return False
    if functions.name_count.get(key, 0) > 1:
        return False
    graph_addresses = graph.addresses_by_name.get(key, ())
    if len(graph_addresses) > 1:
        return False
    if own_address:
        record_addr = _record_address(functions.get(key))
        if record_addr and record_addr != own_address:
            return False
        if graph_addresses and own_address not in graph_addresses:
            return False
    return True


# ---------------------------------------------------------------------------
# ProcessPoolExecutor worker'lari -- top-level (pickle edilebilir)
# ---------------------------------------------------------------------------

_worker_generator: "CCommentGenerator | None" = None
_worker_shared: dict[str, Any] = {}


def _init_comment_worker(
    generator: "CCommentGenerator",
    func_meta: dict[str, Any],
    string_refs: dict[str, Any],
    call_graph: dict[str, Any],
    algo_index: dict[str, Any],
    cfg_index: dict[str, Any] | None,
    formula_index: dict[str, Any] | None,
    output_dir_str: str,
    oneriler: dict[str, list[dict[str, Any]]] | None = None,
) -> None:
    """ProcessPoolExecutor initializer -- her worker process'te bir kez calisir.

    Buyuk read-only dict'ler burada global'e atanir, boylece her dosya
    icin ayri pickle/unpickle yapilmaz (fork COW'dan faydalanir).
    """
    global _worker_generator, _worker_shared
    _worker_generator = generator
    _worker_shared = {
        "func_meta": func_meta,
        "string_refs": string_refs,
        "call_graph": call_graph,
        "algo_index": algo_index,
        "cfg_index": cfg_index,
        "formula_index": formula_index,
        "output_dir": output_dir_str,
        # GK-AD4: dosya adı (uzantısız) → yerel ad önerileri (bayrak a14 ya da B2I2 b2a / b2b; yoksa boş)
        "oneriler": oneriler or {},
    }


def _annotate_file_worker(c_file_path: str) -> tuple[str | None, dict[str, int] | None, str | None]:
    """Tek bir C dosyasini annotate et (process-safe).

    ProcessPoolExecutor icin top-level fonksiyon.  Shared state initializer
    ile _worker_generator ve _worker_shared'e atanmistir.

    Returns:
        (output_path_str | None, counters | None, error_msg | None)
    """
    gen = _worker_generator
    shared = _worker_shared
    c_file = Path(c_file_path)

    try:
        content = c_file.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return None, None, f"Cannot read {c_file.name}: {exc}"

    annotated, file_counters = gen._annotate_file(  # type: ignore[union-attr]
        content=content,
        func_meta=shared["func_meta"],
        string_refs=shared["string_refs"],
        call_graph=shared["call_graph"],
        algo_index=shared["algo_index"],
        filename=c_file.name,
        cfg_index=shared["cfg_index"],
        formula_index=shared["formula_index"],
        oneriler=shared.get("oneriler", {}).get(c_file.stem),
    )

    output_path = Path(shared["output_dir"]) / c_file.name
    try:
        output_path.write_text(annotated, encoding="utf-8")
    except OSError as exc:
        return None, None, f"Cannot write {output_path.name}: {exc}"

    return str(output_path), file_counters, None


# ---------------------------------------------------------------------------
# Ana sinif
# ---------------------------------------------------------------------------

class CCommentGenerator:
    """Ghidra decompile ciktisina akilli yorumlar ekler.

    Yorum tipleri:
    1. Function header block (doxygen-benzeri)
    2. System call annotations (malloc, open, socket vb.)
    3. Vulnerability warnings (strcpy, gets, sprintf vb.)
    4. Control flow annotations (state machine, infinite loop vb.)
    5. Algorithm labels (c_algorithm_id sonuclarindan)
    6. Logic comments -- blok seviyesi mantik yorumlari (error check,
       loop purpose, memory alloc, string compare, branch summary vb.)

    Args:
        config: Merkezi konfigurasyon.
    """

    def __init__(self, config: Config | None = None) -> None:
        self.config = config or Config()

    def generate(
        self,
        decompiled_dir: Path,
        output_dir: Path,
        functions_json: Path | None = None,
        strings_json: Path | None = None,
        call_graph_json: Path | None = None,
        algorithm_results: list[AlgorithmMatch] | None = None,
        cfg_matches: list[dict] | None = None,
        formulas_extracted: list[dict] | None = None,
    ) -> CCommentResult:
        """Ana yorum uretme fonksiyonu.

        Args:
            decompiled_dir: Decompile edilmis C dosyalarinin bulundugu dizin.
            output_dir: Yorumlu dosyalarin yazilacagi dizin.
            functions_json: Fonksiyon metadata (Ghidra ciktisi). Opsiyonel.
            strings_json: String referanslari. Opsiyonel.
            call_graph_json: Cagri grafigi. Opsiyonel.
            algorithm_results: c_algorithm_id'den tespit edilen algoritmalar. Opsiyonel.
            cfg_matches: Computation Recovery CFG fingerprint eslestirmeleri. Opsiyonel.
                Her eleman {"function_name", "matched_algorithm", "confidence", ...} dict.
            formulas_extracted: Computation Recovery formula extraction sonuclari. Opsiyonel.
                Her eleman {"function_name", "ascii", "formula_type", "confidence", ...} dict.

        Returns:
            CCommentResult: Yorum ekleme sonuclari.
        """
        errors: list[str] = []
        output_files: list[Path] = []
        counters = {
            "headers": 0,
            "syscalls": 0,
            "vulns": 0,
            "algos": 0,
            "control": 0,
            "logic": 0,
            "computation": 0,
        }

        # Cikti dizinini olustur
        try:
            output_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            return CCommentResult(
                success=False,
                errors=[f"Cannot create output directory: {exc}"],
            )

        # Metadata yukle ve Ghidra JSON formatindan indexle
        raw_func_meta = self._load_json(functions_json, errors)
        raw_string_refs = self._load_json(strings_json, errors)
        raw_call_graph = self._load_json(call_graph_json, errors)

        # Ghidra JSON'lari {total, program, functions/strings/edges} formatinda.
        # Bunlari fonksiyon ismine gore indexle.
        # İndeksler burada BİR kez sarılır; dosya başına yeniden kurulmaz.
        func_meta = _FunctionIndex.of(self._index_functions(raw_func_meta))
        string_refs = self._index_strings(raw_string_refs)
        call_graph = _CallGraphIndex.of(self._index_call_graph(raw_call_graph))

        # Algoritma sonuclarini fonksiyon bazli indexle
        algo_index = self._index_algorithms(algorithm_results or [])

        # Computation Recovery verilerini fonksiyon bazli indexle
        cfg_index = self._index_cfg_matches(cfg_matches or [])
        formula_index = self._index_formulas(formulas_extracted or [])

        # GK-AD4: bayrak a14'te öneriye inen yerel / parametre adları (c_namer + R1 öneri
        # dosyaları; ``reconstructed`` = girdi dizininin üstü). Bayrak kapalıyken okunmaz.
        # B2I2 (B2I'nin yaması): c_namer'ın b2a / b2b kuralı açıkken de okunur (öneri dosyası
        # aynı düzende; a14 kapalıyken içinde yalnız bu kuralların indirdiği adlar vardır).
        oneriler: dict[str, list[dict[str, Any]]] = {}
        if (_yerel_ad.yerel_ad_esigi_kipi(self.config) == _yerel_ad.YEREL_AD_ESIGI_A14
                or _b2i_yerel_acik(self.config)):
            oneriler = _yerel_ad.onerileri_topla(decompiled_dir.parent)

        # C dosyalarini topla
        c_files = self._collect_c_files(decompiled_dir, errors)
        if not c_files:
            return CCommentResult(
                success=False,
                errors=errors or ["No C files found in decompiled directory"],
            )

        file_paths = [str(f) for f in c_files]
        logger.info(
            "C comment generation: %d files (seri)",
            len(file_paths),
        )

        # v1.20.5: Eskiden ProcessPoolExecutor (fork) kullaniliyordu. PyGhidra JVM
        # (cok-thread'li) ayaktayken Linux'ta fork() diger thread'lerin tuttugu
        # kilitleri (JVM/LMDB/logging) child'a "ebediyen kilitli" kopyaliyor ->
        # futex deadlock. macOS varsayilani 'spawn' oldugu icin orada hic gorulmedi.
        # Comment generation performans-kritik degil ve naming F1'ini ETKILEMEZ;
        # ayni process'te seri calistirmak fork'u tamamen kaldirir. initializer
        # paylasilan read-only state'i bir kez kurar (worker fonksiyonu aynen).
        results: list[tuple[str | None, dict[str, int] | None, str | None]] = []
        _init_comment_worker(
            self,
            func_meta,
            string_refs,
            call_graph,
            algo_index,
            cfg_index,
            formula_index,
            str(output_dir),
            oneriler,
        )
        for fp in file_paths:
            try:
                results.append(_annotate_file_worker(fp))
            except Exception as exc:
                errors.append(f"Comment worker error ({fp}): {exc}")

        for out_path, file_counters, err in results:
            if err:
                errors.append(err)
                continue
            if out_path:
                output_files.append(Path(out_path))
            if file_counters:
                for key in counters:
                    counters[key] += file_counters.get(key, 0)

        total = sum(counters.values())
        logger.info(
            "C comment generation: %d comments added (%d headers, %d syscalls, "
            "%d vulns, %d algos, %d control, %d logic, %d computation)",
            total,
            counters["headers"],
            counters["syscalls"],
            counters["vulns"],
            counters["algos"],
            counters["control"],
            counters.get("logic", 0),
            counters.get("computation", 0),
        )

        return CCommentResult(
            success=True,
            output_files=output_files,
            total_comments_added=total,
            function_headers=counters["headers"],
            syscall_annotations=counters["syscalls"],
            vulnerability_warnings=counters["vulns"],
            algorithm_labels=counters["algos"],
            control_flow_annotations=counters["control"],
            logic_comments=counters.get("logic", 0),
            computation_annotations=counters.get("computation", 0),
            errors=errors,
        )

    # ------------------------------------------------------------------
    # Dosya isleme
    # ------------------------------------------------------------------

    def _annotate_file(
        self,
        content: str,
        func_meta: dict[str, Any],
        string_refs: dict[str, Any],
        call_graph: dict[str, Any],
        algo_index: dict[str, list[AlgorithmMatch]],
        filename: str,
        cfg_index: dict[str, list[dict]] | None = None,
        formula_index: dict[str, list[dict]] | None = None,
        oneriler: list[dict[str, Any]] | None = None,
    ) -> tuple[str, dict[str, int]]:
        """Tek bir C dosyasini isle ve yorumlar ekle.

        ``oneriler`` (GK-AD4; yalnız bayrak a14): bu dosyanın yerel / parametre ad önerileri;
        dosyanın ilk işlevinin belge bloğuna ``@oneri`` satırları olarak yazılır (Ghidra her
        işlevi ayrı dosyaya yazar; öneri dosya adıyla, yani Ghidra işlev adıyla anahtarlıdır).

        Returns:
            (yorumlanmis_icerik, sayac_dict)
        """
        lines = content.split("\n")
        insertions: list[tuple[int, str]] = []
        counters = {"headers": 0, "syscalls": 0, "vulns": 0, "algos": 0, "control": 0,
                     "logic": 0, "computation": 0, "oneri": 0}

        # Fonksiyon baslangiclari bul
        # Ghidra formati: "{" genellikle AYRI satirda olur (bos satirdan sonra bile).
        # Ornekler:
        #   void FUN_100001e40(void)     <- imza satiri
        #                                <- bos satir
        #   {                            <- acilis braces
        # veya:
        #   void func(int x) {           <- tek satirda (nadiren)
        func_starts: list[tuple[int, str, str]] = []  # (line_no, name, params)
        # KR-2: imzanın son satırı (satırlara bölünmüş imzada algoritma yorumu bunun altına).
        sig_end: dict[int, int] = {}
        for i, line in enumerate(lines):
            sig = _match_signature(lines, i)
            if sig:
                name, params, end = sig
                # Ayni satirda "{" varsa kesin fonksiyon. Yoksa imzanin son satirindan
                # sonraki 3 satirda "{" var mi kontrol et (Ghidra formati).
                end_line = lines[end]
                has_brace = "{" in end_line[end_line.rfind(")") + 1:]
                if not has_brace:
                    # Sonraki 3 satira bak -- bos satirlardan sonra "{" gelebilir
                    found_brace = False
                    for j in range(end + 1, min(end + 4, len(lines))):
                        stripped_next = lines[j].strip()
                        if stripped_next == "{":
                            found_brace = True
                            break
                        elif stripped_next == "":
                            continue  # Bos satirlari atla
                        else:
                            break  # Bos olmayan, "{" olmayan satirda dur
                    if not found_brace:
                        continue  # Bu bir fonksiyon tanimi degil
                func_starts.append((i, name, params))
                sig_end[i] = end

        # Üst veri fonksiyonun KENDİ adresiyle aranır; ada göre arama yalnız
        # ad bu fonksiyona aitse yapılır (bkz. _name_is_own).
        functions = _FunctionIndex.of(func_meta)
        graph = _CallGraphIndex.of(call_graph)
        own_address = {
            line_no: self._own_header_address(lines, line_no)
            for line_no, _, _ in func_starts
        }

        def name_is_own(line_no: int, name: str) -> bool:
            return _name_is_own(
                name, _norm_address(own_address[line_no]), functions, graph,
            )

        # Dosya adı (Ghidra adı) en çok BİR fonksiyonu tanımlar. Dosyada birden
        # çok tanım varsa hangisinin olduğu bilinemez: ada göre aramada kullanılmaz.
        own_filename = filename if len(func_starts) == 1 else ""

        # GK-AD4: öneri satırları dosyanın ilk işlevine (bayrak kapalıyken liste boş)
        oneri_alanlari = _yerel_ad.oneri_satirlari(oneriler) if oneriler else []

        # Her fonksiyon icin header block ekle
        for sira, (line_no, func_name, params) in enumerate(func_starts):
            bu_oneriler = oneri_alanlari if sira == 0 else []
            # Onceki satir zaten yorum mu?
            if line_no > 0 and lines[line_no - 1].strip().endswith("*/"):
                if bu_oneriler:
                    # Başlık yazılmıyor: öneriler kaybolmasın, ayrı belge bloğu
                    insertions.append((line_no, _doc_block(bu_oneriler)))
                    counters["oneri"] += len(bu_oneriler)
                continue

            header = self._build_function_header(
                func_name=func_name,
                params=params,
                func_meta=functions,
                string_refs=string_refs,
                call_graph=graph,
                algo_index=algo_index,
                filename=own_filename,
                address=own_address[line_no],
                oneri_alanlari=bu_oneriler,
            )
            if header:
                insertions.append((line_no, header))
                counters["headers"] += 1
                counters["oneri"] += len(bu_oneriler)

        # Satirlik yorumlar: syscall, vuln, logic, control flow
        # Her satirda en fazla BIR yorum eklenir (oncelik: vuln > syscall > logic > control)
        #
        # KISIT: asagidaki dongude satir basina content offset'i gerekiyor. Dongu icinde
        # sum(len(lines[j]) + 1 for j in range(i)) ile hesaplamak O(N^2) -> 235k satirlik
        # girdide ~16 dakika. Dongude "continue" oldugu icin akumulator KAYAR (atlanan
        # satirlarda offset ilerlemez); bu yuzden prefix dizisi ONCEDEN hesaplanir.
        # +1 = split("\n") ile kaybolan satir sonu karakteri.
        line_offsets: list[int] = []
        _acc = 0
        # OP-1 (bayrak kapalıyken pencere bugünkü gibi ham metin)
        pencere_yorumsuz = yorum_penceresi_yorumsuz(self.config)
        for _l in lines:
            line_offsets.append(_acc)
            _acc += len(_l) + 1

        for i, line in enumerate(lines):
            stripped = line.strip()

            # Zaten yorumlu satiri atla
            if stripped.startswith("//") or stripped.startswith("/*"):
                continue

            indent = line[:len(line) - len(line.lstrip())]

            # Vulnerability check (oncelikli)
            vuln_comment = self._check_vulnerability(stripped)
            if vuln_comment:
                insertions.append((i, _inline_comment(indent, vuln_comment)))
                counters["vulns"] += 1
                continue  # Bir satirda bir yorum yeter

            # Syscall annotation
            syscall_comment = self._check_syscall(stripped)
            if syscall_comment:
                insertions.append((i, _inline_comment(indent, syscall_comment)))
                counters["syscalls"] += 1
                continue

            # Logic comment -- blok seviyesi mantik yorumu
            # Surrounding context: satirdan sonraki 300 karakteri ver
            line_offset = line_offsets[i]
            if pencere_yorumsuz:
                ctx_after = yorumsuz_pencere(content, line_offset)
            else:
                ctx_after = content[line_offset:line_offset + MANTIK_PENCERESI]
            logic_comment = self._check_logic_pattern(stripped, ctx_after)
            if logic_comment:
                insertions.append((i, _inline_comment(indent, logic_comment)))
                counters["logic"] += 1
                continue

            # Control flow annotation
            cf_comment = self._check_control_flow(stripped, content)
            if cf_comment:
                insertions.append((i, _inline_comment(indent, cf_comment)))
                counters["control"] += 1

        # Algoritma label'lari: imzanin hemen altina. KR-2: önce işlevin KENDİ adresiyle
        # (dosya başlığı); yoksa ad yalnız bu işleve aitse adla (tespit ile yorum arasında
        # yeniden adlandırılan işlevin etiketi adla bulunamıyordu).
        for line_no, func_name, _ in func_starts:
            algos = _algorithms_for(
                algo_index, own_address[line_no], func_name,
                lambda ln=line_no, fn=func_name: name_is_own(ln, fn),
            )
            for algo in algos:
                label = (
                    f"ALGORITHM: {describe_algorithm(algo)} "
                    f"(confidence: {algo.confidence:.0%}, via {algo.detection_method})"
                )
                # İmzanın son satırından sonraki satıra ekle (tek satırlık imzada eskisiyle aynı)
                insert_at = sig_end.get(line_no, line_no) + 1
                if insert_at < len(lines):
                    indent = "    "
                    insertions.append((insert_at, _inline_comment(indent, label)))
                    counters["algos"] += 1

        # Computation Recovery yorumlari: CFG fingerprint + formula
        # Fonksiyon header blogundan hemen sonra (imza satirinin ustune) eklenir.
        for line_no, func_name, _ in func_starts:
            comp_comments: list[str] = []

            # CFG fingerprint eslesmesi: DEVRE DISI (v1.5.3)
            # 138 template arasi discriminability yetersiz (margin < 0.05).
            # Yanlis spesifik isim, dogru genel profilden daha zararli.
            # Pcode classify (6 profil) primary source olarak kullaniliyor.
            # CFG matching sadece WL hash exact match icin aktif (nadir).
            # Ada göre indeksler: ad başka bir fonksiyonla paylaşılıyorsa yazılmaz.
            own_name = name_is_own(line_no, func_name)

            if cfg_index and func_name in cfg_index and own_name:
                func_cfg = cfg_index[func_name]
                best = max(func_cfg, key=lambda m: m.get("confidence", 0))
                # Sadece WL structure hash exact match (hash_matched flag)
                if best.get("hash_matched", False) and best.get("confidence", 0) > 0.97:
                    comp_comments.append(_line_comment(
                        "[Computation] CFG exact match: %s (hash verified)"
                        % best.get("matched_algorithm", "unknown")
                    ))

            # Formula extraction sonuclari (max 3 per function)
            if formula_index and func_name in formula_index and own_name:
                func_formulas = formula_index[func_name]
                for formula in func_formulas[:3]:
                    expr = formula.get("ascii", "")
                    if expr:
                        ftype = formula.get("formula_type", "")
                        suffix = f" [{ftype}]" if ftype else ""
                        comp_comments.append(_line_comment(
                            "[Computation] Formula: %s%s" % (expr, suffix)
                        ))

            # Yorum satirlarini fonksiyon imzasinin hemen ustune ekle
            for comment in comp_comments:
                insertions.append((line_no, comment))
                counters["computation"] += 1

        # Sirayla ekle (sondan basa)
        insertions.sort(key=lambda x: x[0], reverse=True)
        for line_no, comment_text in insertions:
            lines.insert(line_no, comment_text)

        return "\n".join(lines), counters

    # ------------------------------------------------------------------
    # Fonksiyon header block olusturma
    # ------------------------------------------------------------------

    @staticmethod
    def _own_header_address(lines: list[str], line_no: int) -> str:
        """İmza satırının hemen üstündeki dosya başlığından adresi oku.

        Başlık biçimi (ghidra/headless.py): ``// Address:  00103ce0``. İmzadan
        yukarı yalnız boş satır, yorum ve önişlemci satırları geçilir; araya
        kod girerse başlık başka bir fonksiyonundur ve adres bilinmez ("").
        """
        for i in range(line_no - 1, -1, -1):
            line = lines[i]
            match = _HEADER_ADDRESS_RE.match(line)
            if match:
                return match.group(1)
            stripped = line.strip()
            if stripped and not stripped.startswith(("//", "/*", "*", "#")):
                break
        return ""

    def _build_function_header(
        self,
        func_name: str,
        params: str,
        func_meta: dict[str, Any],
        string_refs: dict[str, Any],
        call_graph: dict[str, Any],
        algo_index: dict[str, list[AlgorithmMatch]],
        filename: str = "",
        address: str = "",
        oneri_alanlari: list[str] | None = None,
    ) -> str:
        """Doxygen-benzeri fonksiyon baslik yorumu olustur.

        ``oneri_alanlari`` (GK-AD4): ``@oneri`` satırları; varsa bloğun sonuna eklenir ve kısa
        başlık atlanmaz (öneri kaybolmasın).

        ``address``: fonksiyonun KENDİ adresi (dosya başlığındaki
        ``// Address:`` satırı). Verilirse üst veri bu adresle aranır. Ada
        göre arama yalnız ad bu fonksiyona aitse yapılır; ad birden çok
        fonksiyona aitse ve adres eşlenemiyorsa alan YAZILMAZ.

        Ornek cikti:
        /**
         * @brief Validates SSL certificate chain
         * @address 0x00143a90
         * @size 256 bytes
         * @called_by handle_tls_handshake (3 sites)
         * @calls X509_verify_cert, SSL_get_peer_certificate
         * @strings "certificate validation failed", "expired cert"
         * @algorithm RSA signature verification (detected)
         * @security Handles sensitive crypto material
         */
        """
        fields: list[str] = []

        functions = _FunctionIndex.of(func_meta)
        graph = _CallGraphIndex.of(call_graph)
        own = _norm_address(address)

        # Orijinal Ghidra ismi (dosya: FUN_1000019c0.c -> FUN_1000019c0).
        # Ada göre aramada fonksiyon adından sonra denenir.
        ghidra_name = ""
        if filename:
            ghidra_name = filename.rsplit(".", 1)[0]
        # Yalnız bu fonksiyona ait olduğu bilinen adlar (ada göre arama için)
        own_names = [
            key for key in (func_name, ghidra_name)
            if _name_is_own(key, own, functions, graph)
        ]

        # Metadata lookup: önce KENDİ adresiyle; olmazsa kendine ait adla.
        meta: dict[str, Any] = {}
        if own and own in functions.by_address:
            meta = functions.by_address[own]
        else:
            for key in own_names:
                meta = functions.get(key) or {}
                if meta:
                    break

        # Call graph: grafik adres taşıyorsa yalnız adresle (ada göre kayıt aynı
        # adlı fonksiyonların BİRLEŞİMİDİR); taşımıyorsa kendine ait adla.
        cg_entry: dict[str, Any] = {}
        if own and graph.by_address:
            cg_entry = graph.by_address.get(own, {})
        else:
            for key in own_names:
                cg_entry = graph.get(key) or {}
                if cg_entry:
                    break
        callees = cg_entry.get("callees", [])

        # String referansları yalnız ada göre indeksli: kendine ait adla.
        func_strings: Any = []
        for key in own_names:
            func_strings = string_refs.get(key) or []
            if func_strings:
                break

        # String referanslarini duzlestir (list[dict] -> list[str] olabilir)
        flat_strings: list[str] = []
        if func_strings:
            for s in func_strings:
                if isinstance(s, dict):
                    flat_strings.append(s.get("value", s.get("string", "")))
                else:
                    flat_strings.append(str(s))

        # @brief -- API profil + string domain ile akilli aciklama
        brief = self._build_smart_brief(func_name, callees, flat_strings or None)
        fields.append(f"@brief {brief}")

        # @address -- metadata'dan
        meta_address = meta.get("address") or meta.get("entry_point")
        if meta_address:
            fields.append(f"@address {meta_address}")
        elif func_name.startswith("FUN_"):
            fields.append(f"@address 0x{func_name[4:]}")

        # @size
        size = meta.get("size") or meta.get("length")
        if size:
            fields.append(f"@size {size} bytes")

        # @params
        if params.strip() and params.strip() != "void":
            param_list = [p.strip() for p in params.split(",") if p.strip()]
            for p in param_list:
                fields.append(f"@param {p}")

        # @called_by -- cagri grafiginden
        callers = cg_entry.get("callers", [])
        if callers:
            caller_str = ", ".join(callers[:5])
            site_count = len(callers)
            fields.append(f"@called_by {caller_str} ({site_count} site{'s' if site_count > 1 else ''})")

        # @calls -- cagri grafiginden
        if callees:
            callee_str = ", ".join(callees[:8])
            fields.append(f"@calls {callee_str}")

        # @strings -- ilgili string referanslari (flat_strings yukarda hazirlandı)
        if flat_strings:
            str_list = [f'"{s}"' for s in flat_strings[:5]]
            fields.append(f"@strings {', '.join(str_list)}")

        # @algorithm -- tespit edilen algoritmalar (KR-2: önce kendi adresiyle)
        for algo in _algorithms_for(
            algo_index, address, func_name, lambda: func_name in own_names,
        ):
            fields.append(
                f"@algorithm {describe_algorithm(algo)} ({algo.category}, "
                f"confidence: {algo.confidence:.0%})"
            )

        # @security -- hassas islev tespiti (kanıt kuralları: _detect_security_relevance).
        # Ad, ancak Ghidra'nın bu adresteki adıyla aynıysa ikilinin kendi simgesidir.
        own_symbol = bool(meta) and meta.get("name") == func_name
        ghidra_params = [
            p.get("name") for p in (meta.get("parameters") or []) if isinstance(p, dict)
        ] if own_symbol else []
        security_note, security_evidence = self._detect_security_relevance(
            func_name, params, callees=callees, own_symbol=own_symbol,
            param_names=ghidra_params,
        )
        if security_note:
            fields.append(f"@security {security_note}")
            if security_evidence:
                fields.append(f"@security_evidence {security_evidence}")

        # GK-AD4: yerel ad önerileri (bayrak kapalıyken boş)
        if oneri_alanlari:
            fields.extend(oneri_alanlari)

        # Cok kisa header'lari atla (sadece brief varsa ve generic ise)
        if len(fields) <= 2 and "FUN_" in func_name:
            return ""

        # Bütün alanlar tek noktadan, temizlenerek yazılır (bkz. _doc_block).
        return _doc_block(fields)

    # ------------------------------------------------------------------
    # Satirlik yorum kontrolleri
    # ------------------------------------------------------------------

    # Modul seviyesinde onceden compile — tek combined regex
    _SYSCALL_COMBINED = re.compile(
        r"\b(" + "|".join(
            re.escape(n) for n in sorted(SYSCALL_DOCS.keys(), key=len, reverse=True)
        ) + r")\s*\(([^)]*)\)"
    ) if SYSCALL_DOCS else None

    @staticmethod
    def _check_syscall(line: str) -> str:
        """Satirda bilinen bir sistem cagrisi varsa aciklama dondur."""
        if not CCommentGenerator._SYSCALL_COMBINED:
            return ""
        match = CCommentGenerator._SYSCALL_COMBINED.search(line)
        if not match:
            return ""
        func_name = match.group(1)
        args = match.group(2).strip()
        doc_template = SYSCALL_DOCS.get(func_name, "")
        if not doc_template:
            return ""

        arg_list = [a.strip() for a in args.split(",") if a.strip()]
        doc = doc_template
        for i, arg in enumerate(arg_list):
            placeholder = f"{{arg{i}}}"
            if placeholder in doc:
                doc = doc.replace(placeholder, _format_arg(arg))
        doc = re.sub(r"\{arg\d+\}", "?", doc)
        return f"{func_name}: {doc}"

    @staticmethod
    def _check_vulnerability(line: str) -> str:
        """Satirda bilinen bir guvenlik acigi pattern'i varsa uyari dondur."""
        for pattern, warning, severity in _VULN_COMPILED:
            if pattern.search(line):
                return f"[{severity}] {warning}"
        return ""

    @staticmethod
    def _check_control_flow(line: str, full_content: str) -> str:
        """Satirda kontrol akisi pattern'i varsa aciklama dondur."""
        for cf in CONTROL_FLOW_PATTERNS:
            match = cf["pattern"].search(line)
            if match:
                if "comment_fn" in cf:
                    return cf["comment_fn"](match, full_content)
                return cf["comment"]
        return ""

    @staticmethod
    def _check_logic_pattern(line: str, context_after: str) -> str:
        """Satirda mantiksal blok pattern'i varsa aciklama dondur.

        Mevcut syscall/vuln/control flow annotation'lardan farkli olarak,
        bu metod KOD BLOGUNU (if/for/while/return) anlar ve ne yaptigini
        aciklar: error check, loop purpose, memory alloc, string compare vb.

        Args:
            line: Kontrol edilecek satir (stripped).
            context_after: Satirdan sonraki ~500 karakter (break/return aramasi icin).

        Returns:
            Bos string (eslesmez) veya kisa (<60 char) yorum metni.
        """
        for pattern, comment_or_fn, category in _LOGIC_COMPILED:
            match = pattern.search(line)
            if not match:
                continue
            # comment_fn veya sabit comment
            if callable(comment_or_fn):
                result = comment_or_fn(match, context_after)
            else:
                result = comment_or_fn
            # Bos sonuc: bu pattern eslesti ama yorum uretmedi (filtrelendi)
            if not result:
                continue
            # Uzunluk siniri: max 60 karakter
            if len(result) > 60:
                result = result[:57] + "..."
            return result
        return ""

    # ------------------------------------------------------------------
    # Yardimci fonksiyonlar
    # ------------------------------------------------------------------

    def _build_smart_brief(
        self, func_name: str, callees: list[str],
        string_refs: list[str] | None = None,
    ) -> str:
        """API profil + string domain ile akilli @brief olustur.

        Callee listesi function_summary_patterns'teki 50+ API combo
        pattern'iyle karsilastirilir. Eslesen varsa o ozet kullanilir,
        yoksa fallback olarak _name_to_description cagirilir.
        """
        from karadul.reconstruction.function_summary_patterns import match_function_summary

        callee_set = set(callees) if callees else set()
        result = match_function_summary(callee_set, string_refs)

        if result:
            summary, conf = result
            return summary

        # Fallback: mevcut isim-tabanli aciklama
        return self._name_to_description(func_name)

    @staticmethod
    def _name_to_description(func_name: str) -> str:
        """Fonksiyon adindan kisa aciklama olustur.

        Ghidra isimlendirme konvansiyonlarini anlar:
        - FUN_XXXXXXXX -> "Function at address 0xXXXXXXXX"
        - _symbol_name -> "Internal: symbol_name"
        - camelCase/snake_case parcalama
        """
        if not func_name:
            return "Unknown function"

        # Ghidra generated
        if func_name.startswith("FUN_"):
            return f"Function at address 0x{func_name[4:]}"

        # Ghidra thunk/entry
        if func_name.startswith("entry"):
            return "Program entry point"
        if func_name == "main":
            return "Program main entry point"

        # Internal symbol
        if func_name.startswith("_"):
            clean = func_name.lstrip("_")
            return f"Internal: {_split_name(clean)}"

        return _split_name(func_name).capitalize()

    @staticmethod
    def _detect_security_relevance(
        func_name: str,
        params: str = "",
        callees: Any = (),
        own_symbol: bool = False,
        param_names: Any = (),
    ) -> tuple[str, str]:
        """``@security`` etiketi ve kanıt satırı: ``(etiket, kanıt)``; yoksa ``("", "")``.

        Kurallar (bkz. "@security kanıt kuralları", TIP-08):
        - Güçlü etiket ("Handles ...") yalnız çağrı kanıtıyla: fonksiyonun çağırdıkları
          arasında o sınıfın gerçek API'si varsa; kanıt satırı API adlarını taşır.
        - Ad kaynaklı etiket yalnız ad ikilinin KENDİ simgesiyse (``own_symbol``; Karadul'un
          önerdiği ad değil) ve adın SÖZCÜKLERİNDEN biri sözlükte tam olarak geçiyorsa verilir;
          metni "By name only: ..." diye nitelenir. Kanca/enjeksiyon etiketi addan verilmez.
        - Parametre etiketi yalnız Ghidra'nın parametre adlarından (``param_names``), yine
          "By parameter name only" niteliğiyle. ``params`` (imza metni) kullanılmaz: Karadul'un
          yeniden adlandırdığı parametreler kanıt değildir.
        """
        hits: dict[str, list[str]] = {}
        for callee in callees or ():
            if not isinstance(callee, str):
                continue
            api = _security_api_name(callee)
            cls = _security_call_class(api)
            if cls and api not in hits.setdefault(cls, []):
                hits[cls].append(api)
        for cls, _phrase in _SECURITY_CLASSES:
            if hits.get(cls):
                return (
                    _SECURITY_STRONG_LABELS[cls],
                    "calls " + ", ".join(hits[cls][:_SECURITY_EVIDENCE_MAX]),
                )

        if own_symbol and func_name and not func_name.startswith("FUN_"):
            words = _name_words(func_name)
            for cls, phrase in _SECURITY_CLASSES:
                vocab = _SECURITY_NAME_WORDS.get(cls)
                if vocab and _words_match(words, vocab):
                    return f"By name only: {phrase} (no call evidence)", ""

        for pname in param_names or ():
            if isinstance(pname, str) and _words_match(_name_words(pname), _SECURITY_PARAM_WORDS):
                return "By parameter name only: receives sensitive data (no call evidence)", ""

        return "", ""

    @staticmethod
    def _index_algorithms(
        algorithms: list[AlgorithmMatch],
    ) -> dict[str, list[AlgorithmMatch]]:
        """Algoritma sonuclarini fonksiyon adi bazli indexle; KR-2: adrese göre de (``by_address``)."""
        index = _AlgorithmIndex()
        for algo in algorithms:
            if algo.function_name not in index:
                index[algo.function_name] = []
            index[algo.function_name].append(algo)
            addr = _algo_address(algo)
            if addr:
                index.by_address.setdefault(addr, []).append(algo)
        return index

    @staticmethod
    def _index_cfg_matches(
        matches: list[dict],
    ) -> dict[str, list[dict]]:
        """CFG fingerprint eslesmelerini fonksiyon adi bazli indexle.

        Her dict: {"function_name": "...", "matched_algorithm": "...", "confidence": 0.9, ...}
        """
        index: dict[str, list[dict]] = {}
        for m in matches:
            fname = m.get("function_name", "")
            if fname:
                if fname not in index:
                    index[fname] = []
                index[fname].append(m)
        return index

    @staticmethod
    def _index_formulas(
        formulas: list[dict],
    ) -> dict[str, list[dict]]:
        """Cikarilan formulleri fonksiyon adi bazli indexle.

        Her dict: {"function_name": "...", "ascii": "...", "formula_type": "...", ...}
        """
        index: dict[str, list[dict]] = {}
        for f in formulas:
            fname = f.get("function_name", "")
            if fname:
                if fname not in index:
                    index[fname] = []
                index[fname].append(f)
        return index

    @staticmethod
    def _index_functions(raw: dict[str, Any]) -> dict[str, Any]:
        """Ghidra functions JSON'unu fonksiyon ismine gore indexle.

        Ghidra formati: {"total": N, "program": "...", "functions": [{"name": "FUN_xxx", "address": "...", ...}]}
        Cikti: {"FUN_xxx": {"address": "...", "size": N, ...}, ...}

        Eger raw zaten fonksiyon ismine gore indexlenmisse (eski format), aynen dondur.
        """
        if not raw:
            return {}
        # Ghidra formati: functions listesi var
        functions = raw.get("functions")
        if isinstance(functions, list):
            return _FunctionIndex.from_records(functions)
        # Eger "functions" yoksa, zaten fonksiyon ismine gore indexli olabilir
        # veya tanimlanamiyor -- raw'i dondur
        return raw

    @staticmethod
    def _index_strings(raw: dict[str, Any]) -> dict[str, Any]:
        """Ghidra strings JSON'unu fonksiyon referansina gore indexle.

        Ghidra formati iki cesit olabilir:
        1. {"strings": [{"value": "...", "function": "FUN_xxx", ...}]}
        2. {"strings": [{"value": "...", "xrefs": [{"function": "..."}]}]}

        Cikti: {"func_name": ["string1", "string2"], ...}
        """
        if not raw:
            return {}
        strings = raw.get("strings")
        if not isinstance(strings, list):
            return raw
        result: dict[str, list[str]] = {}
        for entry in strings:
            if not isinstance(entry, dict):
                continue
            value = entry.get("value", "")
            if not value:
                continue

            # Format 1: dogrudan "function" field'i
            func_name = entry.get("function")
            if func_name:
                if func_name not in result:
                    result[func_name] = []
                if value not in result[func_name]:
                    result[func_name].append(value)
                continue

            # Format 2: xrefs listesi
            xrefs = entry.get("xrefs", [])
            if not xrefs:
                continue
            for xref in xrefs:
                fn = None
                if isinstance(xref, dict):
                    fn = xref.get("function") or xref.get("func_name")
                elif isinstance(xref, str):
                    fn = xref
                if fn:
                    if fn not in result:
                        result[fn] = []
                    if value not in result[fn]:
                        result[fn].append(value)
        return result

    @staticmethod
    def _index_call_graph(raw: dict[str, Any]) -> dict[str, Any]:
        """Ghidra call_graph JSON'unu fonksiyon ismine gore indexle.

        Ghidra formati: {"nodes": [...], "edges": [{"from_name": "A", "to_name": "B"}]}
        Cikti: {"func_name": {"callers": [...], "callees": [...]}, ...}
        """
        if not raw:
            return {}
        edges = raw.get("edges")
        if not isinstance(edges, list):
            return raw
        result = _CallGraphIndex()
        by_address = result.by_address
        for edge in edges:
            if not isinstance(edge, dict):
                continue
            caller = edge.get("from_name", "")
            callee = edge.get("to_name", "")
            if caller:
                if caller not in result:
                    result[caller] = {"callers": [], "callees": []}
                if callee and callee not in result[caller]["callees"]:
                    result[caller]["callees"].append(callee)
            if callee:
                if callee not in result:
                    result[callee] = {"callers": [], "callees": []}
                if caller and caller not in result[callee]["callers"]:
                    result[callee]["callers"].append(caller)

            # Aynı kenar, uçların ADRESİYLE: aynı adlı iki fonksiyon ayrışır.
            caller_addr = _norm_address(edge.get("from"))
            callee_addr = _norm_address(edge.get("to"))
            if caller and caller_addr:
                result.addresses_by_name.setdefault(caller, set()).add(caller_addr)
                entry = by_address.setdefault(caller_addr, {"callers": [], "callees": []})
                if callee and callee not in entry["callees"]:
                    entry["callees"].append(callee)
            if callee and callee_addr:
                result.addresses_by_name.setdefault(callee, set()).add(callee_addr)
                entry = by_address.setdefault(callee_addr, {"callers": [], "callees": []})
                if caller and caller not in entry["callers"]:
                    entry["callers"].append(caller)
        return result

    @staticmethod
    def _collect_c_files(directory: Path, errors: list[str]) -> list[Path]:
        """Dizindeki C/H dosyalarini topla."""
        if not directory.exists():
            errors.append(f"Directory does not exist: {directory}")
            return []
        files: list[Path] = []
        for ext in ("*.c", "*.h", "*.cpp", "*.cc"):
            files.extend(directory.glob(ext))
        for ext in ("**/*.c", "**/*.h", "**/*.cpp", "**/*.cc"):
            for f in directory.glob(ext):
                if f not in files:
                    files.append(f)
        return sorted(files)

    @staticmethod
    def _load_json(
        path: Path | None, errors: list[str],
    ) -> dict[str, Any]:
        """JSON dosyasini yukle, hata olursa bos dict dondur."""
        if path is None or not path.exists():
            return {}
        try:
            with open(path) as f:
                data = json.load(f)
            return data if isinstance(data, dict) else {}
        except (json.JSONDecodeError, OSError) as exc:
            errors.append(f"Cannot load {path.name}: {exc}")
            return {}


# ---------------------------------------------------------------------------
# Modul seviyesi yardimci fonksiyonlar
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# @security kanıt kuralları (2026-11-18 düzeltmesi, TIP-08)
# ---------------------------------------------------------------------------
# Eski kural etiketi adın küçük harfli hâlinde alt dize aramasıyla veriyordu: "patch" ⊂
# "dispatcher" → "Code injection/hooking", "token" ⊂ ifade çözümleyicisi → "authentication",
# "key" ⊂ Redis anahtar adları → "sensitive key material", "rsa" ⊂ "traversal", "sha" ⊂
# "shared". 119 ikilide 4 327 etiket; ad Karadul'un kendi (yanlış olabilen) önerisi de
# olabiliyordu.
#
# Yeni kural:
#   1. "Handles ..." (güçlü) etiketi yalnız ÇAĞRI kanıtıyla: fonksiyonun çağırdıkları arasında
#      sınıfın gerçek API'si (aşağıdaki tablolar; kripto API'leri c_algorithm_id.CRYPTO_APIS
#      ile aynı kaynaktan) bulunmalı. API adları "@security_evidence calls ..." satırına yazılır.
#   2. Ad kaynaklı etiket yalnız ad ikilinin kendi simgesiyse (Ghidra'nın o adresteki adı;
#      Karadul'un önerdiği ad değil) ve adın sözcüklerinden biri sözlükte TAM geçiyorsa;
#      metin "By name only: ... (no call evidence)". Belirsiz sözcükler ("key", "token",
#      "hash", "root", "login", "hook", "patch") sözlükte yok; kanca/enjeksiyon addan verilmez.
#   3. Parametre etiketi yalnız Ghidra'nın parametre adlarından, "By parameter name only".

#: (sınıf, ad kaynaklı etiket ifadesi); sıra öncelik sırasıdır.
_SECURITY_CLASSES: tuple[tuple[str, str], ...] = (
    ("crypto", "cryptographic operations"),
    ("auth", "authentication/credentials"),
    ("key", "sensitive key material"),
    ("tls", "certificates/TLS"),
    ("privilege", "privilege/sandbox operations"),
    ("injection", "code injection/hooking"),
)
_SECURITY_STRONG_LABELS: dict[str, str] = {
    "crypto": "Handles cryptographic operations",
    "auth": "Handles authentication/credentials",
    "key": "Handles sensitive key material",
    "tls": "Handles certificates/TLS",
    "privilege": "Handles privilege/sandbox operations",
    "injection": "Code injection/hooking mechanism",
}
#: Kanıt satırında en çok kaç API adı yazılır.
_SECURITY_EVIDENCE_MAX: int = 3

_CRYPTO_API_CATEGORIES = frozenset({"symmetric_cipher", "hash", "mac", "kdf", "asymmetric", "random"})
_SECURITY_CALL_EXACT: dict[str, frozenset[str]] = {
    "crypto": frozenset(
        n for n, i in CRYPTO_APIS.items() if i.get("category") in _CRYPTO_API_CATEGORIES
    ),
    "tls": frozenset(n for n, i in CRYPTO_APIS.items() if i.get("category") == "protocol"),
    "key": frozenset(n for n, i in CRYPTO_APIS.items() if i.get("category") == "key_management"),
    "auth": frozenset({
        "pam_authenticate", "pam_start", "pam_acct_mgmt", "pam_setcred", "pam_open_session",
        "pam_chauthtok", "getspnam", "getspnam_r", "crypt", "crypt_r", "getpass",
        "readpassphrase", "LogonUserA", "LogonUserW", "LsaLogonUser", "CredReadA", "CredReadW",
        "CredWriteA", "CredWriteW", "AuthorizationCreate", "AuthorizationCopyRights",
        "SecKeychainFindGenericPassword", "SecKeychainFindInternetPassword",
    }),
    "privilege": frozenset({
        "setuid", "seteuid", "setreuid", "setresuid", "setgid", "setegid", "setregid",
        "setresgid", "setgroups", "initgroups", "chroot", "sandbox_init",
        "sandbox_init_with_parameters", "AuthorizationExecuteWithPrivileges",
        "AdjustTokenPrivileges", "ImpersonateLoggedOnUser", "cap_set_proc", "capset",
    }),
    "injection": frozenset({
        "WriteProcessMemory", "CreateRemoteThread", "CreateRemoteThreadEx",
        "NtWriteVirtualMemory", "ZwWriteVirtualMemory", "VirtualAllocEx", "VirtualProtectEx",
        "QueueUserAPC", "NtQueueApcThread", "SetWindowsHookExA", "SetWindowsHookExW",
        "SetThreadContext", "DetourAttach", "DetourTransactionBegin", "MSHookFunction",
        "MSHookMessageEx", "rebind_symbols", "mach_vm_write", "thread_create_running",
    }),
}
#: Kitaplık önekleri (büyük/küçük harf duyarlı; önek API ailesinin kendisidir).
_SECURITY_CALL_PREFIXES: dict[str, tuple[str, ...]] = {
    "crypto": (
        "EVP_", "SHA1_", "SHA224_", "SHA256_", "SHA384_", "SHA512_", "MD4_", "MD5_", "HMAC_",
        "AES_", "DES_", "RSA_", "DSA_", "DH_", "ECDSA_", "ECDH_", "EC_KEY_", "BN_mod_exp",
        "CC_SHA", "CC_MD5", "CCCrypt", "CCHmac", "CCKeyDerivation", "BCrypt",
        # Windows CryptoAPI: ailenin kripto işlevleri (A/W ekleri önekle kapsanır).
        # CryptStringToBinary / CryptBinaryToString kodlamadır (base64), kripto değildir.
        "CryptAcquireContext", "CryptGenRandom", "CryptCreateHash", "CryptHashData",
        "CryptDeriveKey", "CryptGenKey", "CryptEncrypt", "CryptDecrypt", "CryptImportKey",
        "CryptExportKey", "CryptSignHash", "CryptVerifySignature", "CryptProtectData",
        "CryptUnprotectData",
        "crypto_", "mbedtls_", "gcry_", "nettle_",
    ),
    "tls": (
        "SSL_", "TLS_", "TLSv1", "DTLS", "X509_", "SecTrust", "SecCertificate", "gnutls_",
    ),
    "key": ("SecItem", "SecKeychain"),
}


def _security_api_name(callee: str) -> str:
    """Çağrı grafiğindeki adı API adına indir: sürüm eki (``@GLIBC_2.17``) ve Mach-O
    alt çizgisi (``_SHA256_Init``) atılır."""
    name = callee.split("@", 1)[0].strip()
    if name.startswith("_") and not name.startswith("__"):
        name = name[1:]
    return name


def _security_call_class(api: str) -> str:
    """API adının güvenlik sınıfı (yoksa boş): önce tam ad, sonra kitaplık öneki."""
    for cls, _phrase in _SECURITY_CLASSES:
        if api in _SECURITY_CALL_EXACT.get(cls, ()):
            return cls
    if "PrivateKey" in api:
        return "key"
    for cls, _phrase in _SECURITY_CLASSES:
        if api.startswith(_SECURITY_CALL_PREFIXES.get(cls, ())):
            return cls
    return ""


#: Ad sözcükleri (küçük harf, tam sözcük). Sondaki rakamlar atılmış hâli de denenir
#: (sha256 → sha, aes128 → aes). Belirsiz sözcükler bilerek yok. İkililer ardışık sözcüktür.
_SECURITY_NAME_WORDS: dict[str, frozenset] = {
    "crypto": frozenset({
        "encrypt", "decrypt", "encryption", "decryption", "cipher", "ciphertext", "plaintext",
        "crypt", "crypto", "aes", "rsa", "dsa", "ecdsa", "ecdh", "sha", "md4", "md5", "hmac",
        "pbkdf", "pbkdf2", "chacha", "chacha20", "poly1305", "blowfish", "curve25519",
        "ed25519", "x25519", "rc4", "blake", "evp",
    }),
    "auth": frozenset({
        "password", "passwd", "passphrase", "credential", "credentials", "auth",
        "authenticate", "authentication", "pam",
    }),
    "key": frozenset({"privkey", "privatekey", "secret", "secrets", ("private", "key")}),
    "tls": frozenset({"x509", "ssl", "tls", "dtls", "cert", "certificate", "certificates"}),
    "privilege": frozenset({
        "sandbox", "entitlement", "entitlements", "privilege", "privileges", "setuid",
        "setgid", "seteuid", "chroot",
    }),
}
_SECURITY_PARAM_WORDS: frozenset = frozenset({
    "password", "passwd", "passphrase", "secret", "privkey", "privatekey", "credential",
    "credentials", ("private", "key"),
})

_NAME_PART_RE = re.compile(r"[A-Z]+\d*(?=[A-Z][a-z])|[A-Z]?[a-z]+\d*|[A-Z]+\d*|\d+")


def _name_words(name: str) -> list[str]:
    """Adı sözcüklere böl (harf/rakam dışı ayraç, camelCase), küçük harf, sırası korunur.

    ``RedisModuleCommandDispatcher`` → redis, module, command, dispatcher;
    ``SHA256_Update`` → sha256, update; ``RM_ClusterCanonicalKeyNameInSlot`` → rm, cluster, ...
    """
    words: list[str] = []
    for part in re.split(r"[^A-Za-z0-9]+", name):
        words.extend(w.lower() for w in _NAME_PART_RE.findall(part))
    return words


def _words_match(words: list[str], vocab: frozenset) -> bool:
    """Sözcüklerden biri (ya da sondaki rakamları atılmış hâli) sözlükte mi; sözlükteki
    ikililer (``("private", "key")``) ardışık sözcük olarak aranır."""
    for i, w in enumerate(words):
        if w in vocab or w.rstrip("0123456789") in vocab:
            return True
        if i + 1 < len(words) and (w, words[i + 1]) in vocab:
            return True
    return False


def _split_name(name: str) -> str:
    """camelCase veya snake_case ismi bosluklu kelimelere donustur.

    Ornek: "validateSSLCert" -> "validate SSL cert"
            "get_user_data"  -> "get user data"
    """
    # snake_case
    if "_" in name:
        return " ".join(w for w in name.split("_") if w)

    # camelCase / PascalCase
    words = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", name)
    words = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", words)
    return words.lower()


def _format_arg(arg: str) -> str:
    """C arguman degerini okunabilir formata donustur.

    0x100 -> "256 (0x100)"
    sizeof(struct_t) -> aynen birak
    """
    arg = arg.strip()

    # Hex literal
    hex_match = re.match(r"^0x([0-9a-fA-F]+)$", arg)
    if hex_match:
        try:
            decimal = int(hex_match.group(1), 16)
            return f"{decimal} ({arg})"
        except ValueError:
            pass

    return arg
