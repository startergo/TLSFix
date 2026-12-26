#ifndef AQUATRANSPORT_ANISETTE_SERVICE_H
#define AQUATRANSPORT_ANISETTE_SERVICE_H
#define AQ_ANISETTE_JOB "/usr/share/aquatransport/org.aquatransport.anisette.plist"
#define AQ_ANISETTE_EXECUTABLE "/usr/share/aquatransport/aquatransport-anisette"
/* Where the clients reach the broker. A build may name another path, which is how the
 * selftest points the `local:` provider at a socket nothing listens on. */
#ifndef AQ_ANISETTE_SOCKET
#define AQ_ANISETTE_SOCKET "/var/run/org.aquatransport.anisette.sock"
#endif
/* What a client sends with a pending-session request so the broker can verify, through the
 * kernel, that the claimant is the peer of the accepted socket (upstream, 2026-11-30). */
#include <stdint.h>
struct aq_pending_peer_claim {
    uint32_t pid;
    uint32_t descriptor;
};
#endif
