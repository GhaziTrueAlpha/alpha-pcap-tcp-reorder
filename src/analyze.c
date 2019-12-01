#include "analyze.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int capture_stats_init(CaptureStats *stats, uint32_t linktype) {
    memset(stats, 0, sizeof(*stats));
    stats->linktype = linktype;
    return 0;
}

void capture_stats_free(CaptureStats *stats) {
    size_t i;
    if (!stats) {
        return;
    }
    for (i = 0; i < stats->stream_count; i++) {
        free(stats->streams[i].pending);
    }
    free(stats->streams);
    memset(stats, 0, sizeof(*stats));
}
