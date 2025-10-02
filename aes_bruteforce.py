#!/usr/bin/env python3
"""
Threaded AES .aes brute-forcer using pyAesCrypt.

Usage:
    python aes_bruteforce.py --wordlist /path/to/rockyou.txt --target file.aes --threads 8
"""

import argparse
import os
import queue
import sys
import threading
import tempfile
import time

import pyAesCrypt

def worker(name, q, target_file, final_outfile, found_event, buffer_size):
    """
    Worker thread: pulls passwords from queue and tries to decrypt.
    Decrypts to a unique temporary file and, on success, moves it to `final_outfile`.
    """
    while not found_event.is_set():
        try:
            pw = q.get(timeout=1)
        except queue.Empty:
            # queue empty -- check if other threads found password
            continue

        if pw is None:
            # sentinel: no more passwords
            q.task_done()
            break

        pw = pw.rstrip("\n\r")
        if found_event.is_set():
            q.task_done()
            break

        # Prepare a unique temporary output path for this attempt
        thread_id = threading.get_ident()
        tmp_fd, tmp_path = tempfile.mkstemp(prefix=f"decrypt-{thread_id}-", suffix=".tmp")
        os.close(tmp_fd)  # we only need the path; pyAesCrypt will write it

        try:
            # Attempt decrypt
            print(f"[{name}] trying: {pw}", flush=True)
            # If decryptFile succeeds, it writes to tmp_path
            pyAesCrypt.decryptFile(target_file, tmp_path, pw, buffer_size)

            # If we reached here, password worked
            try:
                # Move tmp file to the final destination atomically
                os.replace(tmp_path, final_outfile)
            except Exception:
                # if atomic replace fails, try a fallback copy+remove
                os.remove(final_outfile) if os.path.exists(final_outfile) else None
                os.rename(tmp_path, final_outfile)

            print(f"[{name}] PASSWORD FOUND: {pw}", flush=True)
            found_event.set()

            # Make sure other threads stop; we still mark task_done and exit
            q.task_done()
            break

        except Exception:
            # Decryption failed (wrong password or other error)
            # Remove any temporary file fragments
            try:
                if os.path.exists(tmp_path):
                    os.remove(tmp_path)
            except Exception:
                pass
            # continue trying
        finally:
            q.task_done()

    # thread will exit
    return

def main():
    parser = argparse.ArgumentParser(description="Threaded AES (.aes) brute force using pyAesCrypt.")
    parser.add_argument("--wordlist", "-w", required=True,
                        help="Path to wordlist (one password per line).")
    parser.add_argument("--target", "-t", required=True,
                        help="Path to the .aes file to brute force.")
    parser.add_argument("--threads", "-n", type=int, default=4,
                        help="Number of worker threads (default: 4).")
    parser.add_argument("--buffer-size", type=int, default=64*1024,
                        help="pyAesCrypt buffer size in bytes (default 65536).")
    args = parser.parse_args()

    wordlist_path = args.wordlist
    target_file = args.target
    num_threads = max(1, args.threads)
    buffer_size = args.buffer_size

    if not os.path.isfile(target_file):
        print(f"Error: target file not found: {target_file}", file=sys.stderr)
        sys.exit(2)

    # Determine final output filename: drop trailing ".aes" if present
    if target_file.lower().endswith(".aes"):
        final_outfile = target_file[:-4]
    else:
        final_outfile = target_file + ".decrypted"

    # Queue and threads
    q = queue.Queue(maxsize=1000)  # bounded to avoid runaway memory use
    found_event = threading.Event()
    threads = []

    # Start workers
    for i in range(num_threads):
        t = threading.Thread(target=worker,
                             args=(f"T{i+1}", q, target_file, final_outfile, found_event, buffer_size),
                             daemon=True)
        t.start()
        threads.append(t)

    # Producer: enqueue passwords
    try:
        with open(wordlist_path, "rt", encoding="latin-1", errors="ignore") as f:
            for line in f:
                if found_event.is_set():
                    break
                pw = line.strip("\n\r")
                if not pw:
                    continue
                # Block if queue full
                while True:
                    try:
                        q.put(pw, timeout=1)
                        break
                    except queue.Full:
                        if found_event.is_set():
                            break
                        continue
    except FileNotFoundError:
        print(f"Error: wordlist not found: {wordlist_path}", file=sys.stderr)
        sys.exit(2)

    # Send sentinel None for each worker so they can exit when queue drained
    for _ in range(num_threads):
        q.put(None)

    # Wait until all queued items have been processed (or a password found)
    try:
        # Wait in a loop so we can react to found_event and also handle KeyboardInterrupt
        while not q.empty() and not found_event.is_set():
            time.sleep(0.5)
        # Wait for any remaining tasks to complete
        q.join()
    except KeyboardInterrupt:
        print("Interrupted by user. Stopping...", flush=True)
        found_event.set()

    # Give threads a moment to finish
    for t in threads:
        t.join(timeout=1)

    if found_event.is_set():
        print(f"Finished: password found; decrypted file at: {final_outfile}")
    else:
        print("Finished: password NOT found (exhausted wordlist).")

if __name__ == "__main__":
    main()
