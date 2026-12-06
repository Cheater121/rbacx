# SpiceDB + RBACX local demo

This configuration is for **local development only**. All exposed host ports
bind to `127.0.0.1`. The `.env` file contains a **public example key**, not a
production credential. Never expose this service to an untrusted interface or
reuse its token in production; enable TLS and genuine authentication there.

From the `deploy/compose/spicedb` directory:

```bash
docker compose up -d spicedb
docker compose run --rm zed-import
python demo.py
```

Install `rbacx[rebac-spicedb]` in the Python environment first. The importer
requires a running server; if the server is still starting, rerun the import.
The included relationship model permits Alice to read `clip:clip1`.

The Python demo defaults to the sample key from `.env`. If you change
`SPICEDB_PRESHARED_KEY`, set the **same value** in the Python environment
(the Docker Compose `.env` file is not automatically read by Python):

```powershell
$env:SPICEDB_PRESHARED_KEY = "your-local-demo-key"
python demo.py
```

Shut down the demo with `docker compose down -v`. This is not a production
SpiceDB deployment guide.
