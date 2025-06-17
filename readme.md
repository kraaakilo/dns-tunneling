# dns-tunneling

Proof of concept for sending files through DNS queries. `client.py` base64-encodes selected files, wraps the chunks in base32 DNS labels, and sends them directly to `server.py` over UDP. The server reconstructs files under `dumped_data/<client-ip>/`.

This is an educational tool for authorized environments. The traffic is unencrypted, unauthenticated, and detectable by network monitoring.

Edit `DNS_SERVER` in `client.py` and set the same `TARGET_DOMAIN` in both scripts. File selection is controlled by `search_dir` and `EXTS` near the end of `client.py`.

Start the server. Binding to port 53 normally requires root:

```bash
sudo python3 server.py
```

Then run the client:

```bash
python3 client.py
```

The scripts use only the Python standard library.
