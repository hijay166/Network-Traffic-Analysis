##  detect-beaconing.zeek
##  Author: Tobi Bolaji (@hijay166)
##
##  Custom Zeek script to detect C2 beaconing behaviour by analysing
##  connection intervals to external hosts. Flags flows with regular,
##  low-jitter intervals as potential C2 beaconing.
##
##  Usage:
##      zeek -r suspicious.pcap detect-beaconing.zeek
##      # Output: beaconing.log

@load base/protocols/conn

module BeaconDetector;

export {
    ## Log stream identifier
    redef enum Log::ID += { LOG };

    ## Log record definition
    type Info: record {
        ts:            time    &log;  ##< Timestamp of detection
        src_ip:        addr    &log;  ##< Source (internal) IP
        dst_ip:        addr    &log;  ##< Destination (C2) IP
        dst_port:      port    &log;  ##< Destination port
        connections:   count   &log;  ##< Total connection count
        avg_interval:  double  &log;  ##< Average interval in seconds
        jitter:        double  &log;  ##< Standard deviation of intervals
        confidence:    string  &log;  ##< HIGH / MEDIUM / LOW
        mitre:         string  &log;  ##< MITRE ATT&CK technique
    };

    ## Minimum connections to a single IP before analysing for beaconing
    const min_connections: count = 10 &redef;

    ## Maximum jitter (seconds) to flag as high-confidence beaconing
    const high_confidence_jitter: double = 2.0 &redef;

    ## Maximum jitter (seconds) to flag as medium-confidence beaconing
    const medium_confidence_jitter: double = 5.0 &redef;

    ## Minimum interval (seconds) — below this it's a scan not a beacon
    const min_interval: double = 5.0 &redef;

    ## Maximum interval (seconds) — above this it's too slow to be C2
    const max_interval: double = 3600.0 &redef;
}

## Internal tracking: connection timestamps per flow
global connection_log: table[addr, addr, port] of vector of time &create_expire=1hr;

## Private network ranges — we only care about external destinations
const private_ranges: set[subnet] = {
    10.0.0.0/8,
    172.16.0.0/12,
    192.168.0.0/16,
    127.0.0.0/8,
    169.254.0.0/16,
};

## Helper: check if an IP is internal/private
function is_private(ip: addr): bool
    {
    for (subnet in private_ranges)
        {
        if (ip in subnet)
            return T;
        }
    return F;
    }

## Helper: calculate mean of a vector of doubles
function mean(vals: vector of double): double
    {
    if (|vals| == 0)
        return 0.0;
    local total = 0.0;
    for (i in vals)
        total += vals[i];
    return total / |vals|;
    }

## Helper: calculate standard deviation of a vector of doubles
function stdev(vals: vector of double, avg: double): double
    {
    if (|vals| < 2)
        return 0.0;
    local variance = 0.0;
    for (i in vals)
        variance += (vals[i] - avg) ^ 2;
    return sqrt(variance / |vals|);
    }

## Initialise log stream
event zeek_init()
    {
    Log::create_stream(BeaconDetector::LOG, [$columns=Info, $path="beaconing"]);
    print "BeaconDetector: Loaded. Minimum connections to analyse:", min_connections;
    }

## Hook into every completed connection
event connection_state_remove(c: connection)
    {
    local src = c$id$orig_h;
    local dst = c$id$resp_h;
    local dport = c$id$resp_p;

    ## Only track outbound connections to external IPs
    if (!is_private(src) || is_private(dst))
        return;

    ## Only TCP
    if (c$id$resp_p !in set(1/tcp .. 65535/tcp))
        return;

    ## Record this connection's timestamp
    if ([src, dst, dport] !in connection_log)
        connection_log[src, dst, dport] = vector();

    connection_log[src, dst, dport] += c$start_time;
    }

## Analyse collected data periodically
event zeek_done()
    {
    for (flow in connection_log)
        {
        local src    = flow[0];
        local dst    = flow[1];
        local dport  = flow[2];
        local times  = connection_log[flow];

        ## Need enough connections
        if (|times| < min_connections)
            next;

        ## Sort timestamps (Zeek vectors are insertion-ordered)
        ## Calculate intervals between consecutive connections
        local intervals: vector of double = vector();
        local sorted_times = times;

        for (i in sorted_times)
            {
            if (i == 0)
                next;
            local interval = interval_to_double(sorted_times[i] - sorted_times[i-1]);
            if (interval > 0.0)
                intervals += interval;
            }

        if (|intervals| < 3)
            next;

        local avg = mean(intervals);
        local jitter = stdev(intervals, avg);

        ## Sanity check: interval must be within reasonable C2 range
        if (avg < min_interval || avg > max_interval)
            next;

        ## Only flag low-jitter patterns
        if (jitter > medium_confidence_jitter)
            next;

        ## Determine confidence level
        local confidence = "LOW";
        if (jitter <= high_confidence_jitter)
            confidence = "HIGH";
        else if (jitter <= medium_confidence_jitter)
            confidence = "MEDIUM";

        ## Write beaconing log entry
        Log::write(BeaconDetector::LOG, [
            $ts          = network_time(),
            $src_ip      = src,
            $dst_ip      = dst,
            $dst_port    = dport,
            $connections = |times|,
            $avg_interval = avg,
            $jitter      = jitter,
            $confidence  = confidence,
            $mitre       = "T1071.001"
        ]);

        ## Also print to console
        print fmt("[BeaconDetector] %s CONFIDENCE BEACON: %s -> %s:%s | %d conns | avg %.1fs | jitter ±%.1fs",
                  confidence, src, dst, dport, |times|, avg, jitter);
        }
    }
