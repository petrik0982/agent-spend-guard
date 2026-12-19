#!/usr/bin/env bash
# Test the actual signer image without a shell in it, real keys, external network or host data.
# The only writable persistent mount is a freshly created anonymous test volume.
set -euo pipefail
image=${1:?usage: bash tools/signer-container-smoke.sh IMAGE}
probe=tools/signer-container-probe.mjs
volume=$(docker volume create)
cid=""
cleanup() {
  if [[ -n "$cid" ]]; then docker rm -f "$cid" >/dev/null || true; fi
  docker volume rm "$volume" >/dev/null || true
}
trap cleanup EXIT
flags=(--network none --read-only --cap-drop ALL --security-opt no-new-privileges
  --tmpfs /tmp:size=16m,mode=1777 --pids-limit 128 --memory 256m --cpus 1
  --mount "type=volume,src=$volume,dst=/app/signer-data")
# The only key/token values are generated in the fresh local test volume.
# Use a publicly known test-only HMAC value; never load a host env file into this container.
audit=ASG_SMOKE_AUDIT_KEY=container-smoke-authentication-fixture-not-a-secret
docker run --rm -i "${flags[@]}" --entrypoint node "$image" --input-type=module - init < "$probe"
cid=$(docker run -d "${flags[@]}" -e "$audit" "$image")

# The actual image HEALTHCHECK must transition to healthy, including after restart.
wait_healthy() {
  local state i
  for ((i=0; i<90; i++)); do
    state=$(docker inspect --format '{{.State.Status}} {{.State.Health.Status}}' "$cid")
    if [[ "$state" == "running healthy" ]]; then return 0; fi
    if [[ "$state" != "running starting" ]]; then
      echo "Signer container is not healthy: $state" >&2
      docker logs "$cid" >&2
      return 1
    fi
    sleep 1
  done
  docker logs "$cid" >&2
  echo "Signer container healthcheck timed out" >&2
  return 1
}
wait_healthy
docker exec -i "$cid" node --input-type=module - first < "$probe"
docker restart -t 10 "$cid" >/dev/null
wait_healthy
docker exec -i "$cid" node --input-type=module - restart < "$probe"
docker stop -t 10 "$cid" >/dev/null
echo "Signer container smoke passed: isolation, non-root, runtime closure, health, signing, nonce/lifetime after restart, HMAC audit."
