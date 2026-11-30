# Omar Khalil | Sprint II

Omar owns Assets (5002), Incidents (5003), and Playbooks (5009). See the Sprint II Word report for evidence and results.

## Build and test

Create and activate a Python 3.13 virtual environment. With GNU Make installed, run the following from each of `services/assets`, `services/incidents`, and `services/playbooks`.

```sh
make install
make clean build test package
```

`install` installs the shared runtime and development dependencies. `build` invokes PyBuilder to compile the service and shared modules. `test` runs the service-specific pytest suite against in-memory SQLite. `package` runs the build and produces a service source ZIP under `target/`. `clean` removes that generated output directory. The ZIP is for service distribution. Course submission consists of individual files.

From the repository root, replace `assets` with `incidents` or `playbooks` as needed.

```sh
python -m pytest tests/sprint2_omar/test_assets.py --cov=services.assets --cov-report=term-missing
python -m sprint2_omar.profile assets --baseline-zip "/path/to/original-sprint1.zip"
```

The profiler loads the Sprint I service from the original archive and compares it with current source. The same synthetic SQLite dataset and list requests are used for both implementations. The script checks complete output equality before measuring wall time, cProfile, line_profiler, memory_profiler RSS and tracemalloc allocation peaks.

## Deploy locally

In PowerShell, set a fresh shared JWT signing secret before using Compose. The deployment creates a development database with seeded demonstration accounts.

```powershell
$env:OMAR_JWT_SECRET = [guid]::NewGuid().ToString() + [guid]::NewGuid().ToString()
docker compose -f compose.omar.yml up --build -d --wait
docker compose -f compose.omar.yml ps
docker compose -f compose.omar.yml logs db-init assets incidents playbooks
docker compose -f compose.omar.yml stop assets
docker compose -f compose.omar.yml start assets
docker compose -f compose.omar.yml down
```

The default Compose bridge gives containers DNS names for their HTTP dependencies. Host ports bind to loopback. SQLite data lives in the project-specific named volume and survives `down` and service restarts.

## HTTP evidence and enhancements

Run `python -m sprint2_omar.demo` from the repository root. Import `postman/OmarKhalil-Sprint2.postman_collection.json` into Postman and run all folders in order. The demo binds to separate loopback ports, creates a disposable database, and simulates unexpected and temporary database failures on authenticated list requests. These fault switches are defined in the isolated demo harness. The Docker images exclude the harness.

For a scripted run and a real Users-service outage check, pass `--postman` with the path to the Postman CLI executable.

- **Assets readiness** checks a query against the asset table and the Users health API. `GET /ready` returns 200 if both are available and 503 on failure. `GET /health` remains the liveness endpoint.
- **Incident analytics** provides `GET /incidents/analytics` for administrators and auditors, with total counts and distributions by severity and status. Configured categories with no rows appear as zero.
- **Playbook API versioning** provides `GET /api/v2/playbooks?limit=25&offset=0` as a compact paginated view. The v1 list remains at `GET /playbooks`. There is no scheduled v1 sunset. Any future retirement should follow published migration instructions and a notice period.

The three services return 400 for request validation errors. Sprint I examples that expect 422 document the old status behavior.
