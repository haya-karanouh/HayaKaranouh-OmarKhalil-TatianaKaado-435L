# Haya Karanouh Sprint II

This work covers Users and Identity Management (5001), Security Audit Logging (5005), and Notifications (5008).

## Build and test

Activate a Python 3.13 or 3.14 virtual environment, then run these targets from each of `services/users`, `services/logs` and `services/notifications`.

```sh
make install
make clean build test package
unzip -l target/*.zip
```

Each `build.py` declares the service's name, version and runtime dependencies. `install` installs the runtime and development dependencies. `build` uses PyBuilder to compile the service and shared Python modules. `test` runs the service's pytest suite against isolated in-memory SQLite. `package` builds a source ZIP in `target/` with the associated dependency manifests. `clean` removes the generated `target/` directory.

Coverage from the repository root:

```sh
python -m pytest tests/sprint2_haya \
  --cov=services.users --cov=services.logs --cov=services.notifications \
  --cov-report=term-missing
```

## Docker deployment

From the repository root, set a new JWT signing secret for this local stack and run Compose. The default published ports match Sprint I. Set `HAYA_USERS_PORT`, `HAYA_LOGS_PORT` and `HAYA_NOTIFICATIONS_PORT` to use different host ports when another stack is running.

```sh
export HAYA_JWT_SECRET="$(openssl rand -hex 32)"
docker compose -f compose.haya.yml up --build -d --wait
docker compose -f compose.haya.yml images
docker compose -f compose.haya.yml ps -a
docker compose -f compose.haya.yml logs db-init users logs notifications
docker compose -f compose.haya.yml stop users
docker compose -f compose.haya.yml start --wait users
docker compose -f compose.haya.yml down
```

Docker builds three Python 3.13 images. Waitress runs each app as a non-root user. Compose publishes ports to loopback and uses its default bridge for service-name DNS. The database initializer seeds development data and applies the Audit Logs index. The `haya-data` named volume retains SQLite records across restarts and ordinary `down`. For an existing SQLite database outside Compose, activate the venv, set `DATABASE_URL` if needed and run `python -m services.logs.indexes` to install the index in place.

## HTTP status evidence

The three assigned services return JSON with 400 for invalid input, 401 for missing or invalid authentication, 403 for forbidden roles, 404 for absent resources, 500 for unexpected faults and 503 for temporary database or required peer unavailability. Unexpected errors are recorded in server logs and clients receive a generic 500. Known SQLite lock failures roll back the request transaction and return 503. Older Sprint I collections document the former 422 validation behavior.

Import the [Sprint II Postman collection](../postman/HayaKaranouh-Sprint2.postman_collection.json) and run the folders in order against the loopback demo.

```sh
python -m sprint2_haya.demo
# Or execute Postman CLI and the circuit recovery sequence in one run.
python -m sprint2_haya.demo --postman /path/to/postman
```

The demo creates disposable data. Its two fault cases exercise the actual 500 and 503 handlers through authorized HTTP requests. The fault hooks exist only in the demo module, outside the deployable images. The circuit sequence makes real HTTP calls to Users with a controlled upstream delay. The rate-limiting folder uses a separate Users listener configured for two attempts per 60 seconds.

## Before and after profiling

From the repository root, export the Sprint I service sources into a temporary folder and run the same workload twice for each service, using a fresh database for each run.

```sh
baseline="$(mktemp -d)"
git archive f26a6b0 common services | tar -x -C "$baseline"
for service in users logs notifications; do
  python -m sprint2_haya.profile "$service" --source "$baseline"
  python -m sprint2_haya.profile "$service"
done
```

Compare the reported output hashes before interpreting the timings. The three workloads list 10,000 Users, filter one day of 120,000 Audit Logs, and create five Notifications using a live Users peer with 10,000 accounts. Each run reports the median wall time, cProfile cumulative time, line_profiler timings, memory_profiler RSS and tracemalloc peak allocations. The Notifications benchmark isolates the recipient lookup by disabling its separate best-effort audit call.

## Professional enhancements

| Owner | Service | Enhancement |
| --- | --- | --- |
| Haya Karanouh | Users | Fixed-window login rate limiting by direct client IP. Configure `USERS_LOGIN_LIMIT` (default 30) and `USERS_LOGIN_WINDOW` (default 60 seconds). The limiter responds with 429 and `Retry-After`. It shares state across threads within one process. A reverse proxy can combine client IPs, and multiple service processes would each have their own limit. |
| Haya Karanouh | Audit Logs | SQLite expression index on calendar date, timestamp and ID. The profile command shows the before-and-after query plans. The index supports date filtering and preserves timestamp-descending and ID-descending tie order. It adds storage and maintenance work on inserts and deletes. |
| Haya Karanouh | Notifications | Circuit breaker around the service-only Users recipient lookup. Configure `NOTIFICATIONS_USERS_TIMEOUT` (default 1 second), `NOTIFICATIONS_BREAKER_THRESHOLD` (default 3 failures) and `NOTIFICATIONS_BREAKER_COOLDOWN` (default 15 seconds). When the circuit is open the service returns 503 with `Retry-After` and creates no notification. One request probes after cooldown. A valid answer, including a confirmed missing recipient, closes the circuit. Circuit state is process-local. |
