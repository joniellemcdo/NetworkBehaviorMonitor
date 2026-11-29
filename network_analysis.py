
from io import StringIO
import math
import pandas as pd
from network_capture import capture_packets, find_adapter


# Diagnostic Thresholds

# Initial thresholds to be refined through controlled network testing.
diagnostic_thresholds = {
    "min_capture_time": 10,
    "min_tcp_data_packets": 100,
    "min_rtt_samples": 30,
    "min_capture_intervals": 3,

    "retransmission_warning": 1.0,
    "retransmission_critical": 5.0,

    "rtt_warning": 50.0,
    "rtt_critical": 100.0,

    "rtt_variability_warning": 20.0,
    "rtt_variability_critical": 50.0,

    "affected_intervals_warning": 30.0,
    "affected_intervals_critical": 70.0
}


# Statistical Helper Functions

def calculate_timing_stats(values):
    """Calculate timing statistics in milliseconds."""

    values = pd.to_numeric(values, errors="coerce").dropna() * 1000

    return {
        "count": len(values),
        "average": values.mean(),
        "minimum": values.min(),
        "maximum": values.max(),
        "median": values.median(),
        "std": values.std(ddof=0),
        "p95": values.quantile(0.95),
        "sum": values.sum(),
        "sum_squared": (values ** 2).sum()
    }


def calculate_percentage(numerator, denominator):
    """Calculate a percentage when valid samples are available."""

    if denominator <= 0:
        return float("nan")

    return numerator / denominator * 100


def calculate_combined_timing(count, total, total_squared):
    """Combine timing measurements across capture intervals."""

    if count <= 0:
        return float("nan"), float("nan")

    average = total / count

    # Measure timing consistency across the entire session.
    variance = (total_squared / count) - (average ** 2)
    standard_deviation = math.sqrt(max(0, variance))

    return average, standard_deviation


# Individual Capture Analysis

def analyze_packets(raw_data, duration=10):
    """Calculate network performance metrics from captured packet data."""

    if duration <= 0:
        raise ValueError("Capture duration must be greater than zero.")

    df = pd.read_csv(StringIO(raw_data))

    # General packet statistics
    total_packets = len(df)

    total_bytes = pd.to_numeric(
        df["frame.len"], errors="coerce"
    ).sum()

    # Identify TCP packets and data-carrying TCP segments.
    tcp_mask = df["tcp.stream"].notna()
    tcp_packets = int(tcp_mask.sum())

    tcp_payload = pd.to_numeric(df["tcp.len"], errors="coerce")

    tcp_data_packets = int(
        (tcp_mask & (tcp_payload > 0)).sum()
    )

    # TCP retransmission analysis
    retransmission_fields = [
        "tcp.analysis.retransmission",
        "tcp.analysis.fast_retransmission",
        "tcp.analysis.spurious_retransmission"
    ]

    # Count each retransmitted packet only once.
    retransmission_mask = (
        df[retransmission_fields].notna().any(axis=1) & tcp_mask
    )

    retransmissions = int(retransmission_mask.sum())

    data_retransmissions = int(
        (retransmission_mask & (tcp_payload > 0)).sum()
    )

    fast_retransmissions = int(
        df["tcp.analysis.fast_retransmission"].notna().sum()
    )

    spurious_retransmissions = int(
        df["tcp.analysis.spurious_retransmission"].notna().sum()
    )

    retransmission_rate = calculate_percentage(
        retransmissions, tcp_packets
    )

    data_retransmission_rate = calculate_percentage(
        data_retransmissions, tcp_data_packets
    )

    # Additional TCP delivery indicators
    duplicate_acks = int(
        df["tcp.analysis.duplicate_ack"].notna().sum()
    )

    out_of_order = int(
        df["tcp.analysis.out_of_order"].notna().sum()
    )

    # Exclude the first packet because it has no preceding packet.
    interarrival = calculate_timing_stats(
        df["frame.time_delta"].iloc[1:]
    )

    # RTT based on captured TCP acknowledgments.
    rtt = calculate_timing_stats(df["tcp.analysis.ack_rtt"])

    # Convert captured bytes to megabits per second.
    throughput = (total_bytes * 8) / (duration * 1_000_000)

    return {
        # General packet measurements
        "total_packets": total_packets,
        "total_bytes": int(total_bytes),
        "tcp_packets": tcp_packets,
        "tcp_data_packets": tcp_data_packets,

        # TCP delivery measurements
        "retransmissions": retransmissions,
        "retransmission_rate": retransmission_rate,
        "data_retransmissions": data_retransmissions,
        "data_retransmission_rate": data_retransmission_rate,
        "fast_retransmissions": fast_retransmissions,
        "spurious_retransmissions": spurious_retransmissions,
        "duplicate_acks": duplicate_acks,
        "out_of_order": out_of_order,

        # Throughput
        "throughput_mbps": throughput,

        # Packet interarrival time
        "avg_interarrival_ms": interarrival["average"],
        "min_interarrival_ms": interarrival["minimum"],
        "max_interarrival_ms": interarrival["maximum"],
        "std_interarrival_ms": interarrival["std"],
        "interarrival_samples": interarrival["count"],
        "interarrival_sum_ms": interarrival["sum"],
        "interarrival_sum_squared": interarrival["sum_squared"],

        # Round-trip time
        "avg_rtt_ms": rtt["average"],
        "min_rtt_ms": rtt["minimum"],
        "max_rtt_ms": rtt["maximum"],
        "median_rtt_ms": rtt["median"],
        "std_rtt_ms": rtt["std"],
        "p95_rtt_ms": rtt["p95"],
        "rtt_samples": rtt["count"],
        "rtt_sum_ms": rtt["sum"],
        "rtt_sum_squared": rtt["sum_squared"]
    }


# Session-Wide Network Analysis

def analyze_session(history):
    """Calculate overall statistics from all capture intervals."""

    df = pd.DataFrame(history)

    if df.empty:
        return None

    # General session statistics
    total_captures = len(df)
    total_capture_time = df["capture_duration"].sum()

    total_packets = int(df["total_packets"].sum())
    total_bytes = int(df["total_bytes"].sum())
    tcp_packets = int(df["tcp_packets"].sum())
    tcp_data_packets = int(df["tcp_data_packets"].sum())

    # Combine retransmission counts before calculating percentages.
    retransmissions = int(df["retransmissions"].sum())
    data_retransmissions = int(df["data_retransmissions"].sum())

    retransmission_rate = calculate_percentage(
        retransmissions, tcp_packets
    )

    data_retransmission_rate = calculate_percentage(
        data_retransmissions, tcp_data_packets
    )

    fast_retransmissions = int(
        df["fast_retransmissions"].sum()
    )

    spurious_retransmissions = int(
        df["spurious_retransmissions"].sum()
    )

    duplicate_acks = int(df["duplicate_acks"].sum())
    out_of_order = int(df["out_of_order"].sum())

    # Calculate throughput using total bytes and capture time.
    avg_throughput = (
        (total_bytes * 8) / (total_capture_time * 1_000_000)
        if total_capture_time > 0 else float("nan")
    )

    min_throughput = df["throughput_mbps"].min()
    max_throughput = df["throughput_mbps"].max()
    std_throughput = df["throughput_mbps"].std(ddof=0)

    # Combine RTT measurements using individual sample counts.
    rtt_samples = int(df["rtt_samples"].sum())

    avg_rtt, std_rtt = calculate_combined_timing(
        rtt_samples,
        df["rtt_sum_ms"].sum(),
        df["rtt_sum_squared"].sum()
    )

    min_rtt = df["min_rtt_ms"].min()
    max_rtt = df["max_rtt_ms"].max()

    # Combine packet interarrival measurements.
    interarrival_samples = int(df["interarrival_samples"].sum())

    avg_interarrival, std_interarrival = calculate_combined_timing(
        interarrival_samples,
        df["interarrival_sum_ms"].sum(),
        df["interarrival_sum_squared"].sum()
    )

    min_interarrival = df["min_interarrival_ms"].min()
    max_interarrival = df["max_interarrival_ms"].max()

    # Identify intervals containing detected retransmissions.
    affected_intervals = int(
        (df["retransmissions"] > 0).sum()
    )

    affected_interval_rate = calculate_percentage(
        affected_intervals, total_captures
    )

    return {
        # Session statistics
        "total_captures": total_captures,
        "total_capture_time": total_capture_time,
        "total_packets": total_packets,
        "total_bytes": total_bytes,
        "tcp_packets": tcp_packets,
        "tcp_data_packets": tcp_data_packets,

        # TCP delivery statistics
        "retransmissions": retransmissions,
        "retransmission_rate": retransmission_rate,
        "data_retransmissions": data_retransmissions,
        "data_retransmission_rate": data_retransmission_rate,
        "fast_retransmissions": fast_retransmissions,
        "spurious_retransmissions": spurious_retransmissions,
        "duplicate_acks": duplicate_acks,
        "out_of_order": out_of_order,
        "affected_intervals": affected_intervals,
        "affected_interval_rate": affected_interval_rate,

        # Throughput statistics
        "avg_throughput_mbps": avg_throughput,
        "min_throughput_mbps": min_throughput,
        "max_throughput_mbps": max_throughput,
        "std_throughput_mbps": std_throughput,

        # Packet interarrival statistics
        "avg_interarrival_ms": avg_interarrival,
        "min_interarrival_ms": min_interarrival,
        "max_interarrival_ms": max_interarrival,
        "std_interarrival_ms": std_interarrival,
        "interarrival_samples": interarrival_samples,

        # Round-trip time statistics
        "avg_rtt_ms": avg_rtt,
        "min_rtt_ms": min_rtt,
        "max_rtt_ms": max_rtt,
        "std_rtt_ms": std_rtt,
        "rtt_samples": rtt_samples
    }


# Diagnostic Helper Functions

def evaluate_metric(value, warning, critical):
    """Classify a measurement using the configured thresholds."""

    if pd.isna(value):
        return "unavailable"

    if value > critical:
        return "critical"

    if value >= warning:
        return "warning"

    return "normal"


# Network Diagnostic Logic

def diagnose_session(session):
    """Evaluate session statistics and identify potential issues."""

    thresholds = diagnostic_thresholds

    diagnosis = {
        "status": "insufficient_data",
        "delivery_status": "unavailable",
        "response_status": "unavailable",
        "consistency_status": "unavailable",
        "recurrence_status": "unavailable",
        "issues": [],
        "limitations": []
    }

    # Verify that enough network activity has been collected.
    if session is None or session["total_packets"] == 0:
        diagnosis["limitations"].append("no_network_activity")
        return diagnosis

    if session["total_capture_time"] < thresholds["min_capture_time"]:
        diagnosis["limitations"].append("short_capture")
        return diagnosis

    # TCP delivery assessment
    if session["tcp_data_packets"] >= thresholds["min_tcp_data_packets"]:

        diagnosis["delivery_status"] = evaluate_metric(
            session["data_retransmission_rate"],
            thresholds["retransmission_warning"],
            thresholds["retransmission_critical"]
        )

        if diagnosis["delivery_status"] in ["warning", "critical"]:
            diagnosis["issues"].append("retransmissions")

    else:
        diagnosis["limitations"].append("insufficient_tcp_data")

    # Response time and consistency assessment
    if session["rtt_samples"] >= thresholds["min_rtt_samples"]:

        diagnosis["response_status"] = evaluate_metric(
            session["avg_rtt_ms"],
            thresholds["rtt_warning"],
            thresholds["rtt_critical"]
        )

        diagnosis["consistency_status"] = evaluate_metric(
            session["std_rtt_ms"],
            thresholds["rtt_variability_warning"],
            thresholds["rtt_variability_critical"]
        )

        if diagnosis["response_status"] in ["warning", "critical"]:
            diagnosis["issues"].append("high_response_time")

        if diagnosis["consistency_status"] in ["warning", "critical"]:
            diagnosis["issues"].append("inconsistent_response_time")

    else:
        diagnosis["limitations"].append("insufficient_rtt_samples")

    # Recurring delivery issues
    if (
        session["total_captures"] >= thresholds["min_capture_intervals"]
        and session["tcp_data_packets"] >= thresholds["min_tcp_data_packets"]
    ):
        diagnosis["recurrence_status"] = evaluate_metric(
            session["affected_interval_rate"],
            thresholds["affected_intervals_warning"],
            thresholds["affected_intervals_critical"]
        )

        # Recurrence supports an existing delivery issue.
        if (
            diagnosis["recurrence_status"] in ["warning", "critical"]
            and diagnosis["delivery_status"] in ["warning", "critical"]
        ):
            diagnosis["issues"].append("recurring_retransmissions")

    else:
        diagnosis["limitations"].append("insufficient_recurrence_data")

    # Determine overall severity using the primary indicators.
    primary_statuses = [
        diagnosis["delivery_status"],
        diagnosis["response_status"],
        diagnosis["consistency_status"]
    ]

    if "critical" in primary_statuses:
        diagnosis["status"] = "critical"

    elif "warning" in primary_statuses:
        diagnosis["status"] = "warning"

    elif "unavailable" in primary_statuses:
        diagnosis["status"] = "insufficient_data"

    else:
        diagnosis["status"] = "normal"

    return diagnosis


# User-Friendly Messages

status_messages = {
    "normal": "Your connection looks good!",
    "warning": "We noticed a few possible connection problems.",
    "critical": "Your connection may be having serious problems.",
    "insufficient_data": "We need a little more information."
}


issue_messages = {
    "retransmissions": (
        "Some information had to be sent again."
    ),

    "high_response_time": (
        "Information is taking longer than expected "
        "to get a response."
    ),

    "inconsistent_response_time": (
        "Sometimes information gets a quick response, "
        "and sometimes it takes much longer."
    ),

    "recurring_retransmissions": (
        "Information had to be sent again several times "
        "throughout your check."
    )
}


limitation_messages = {
    "no_network_activity": (
        "We didn't see any information moving through "
        "the selected connection."
    ),

    "short_capture": (
        "We didn't have enough time to fully check your connection."
    ),

    "insufficient_tcp_data": (
        "There wasn't enough information to fully check "
        "how reliably it was being delivered."
    ),

    "insufficient_rtt_samples": (
        "We couldn't collect enough information to check "
        "how quickly your connection responds."
    ),

    "insufficient_recurrence_data": (
        "We couldn't fully check whether delivery problems "
        "were happening repeatedly."
    )
}


# Plain-Language Explanation

def generate_explanation(session, diagnosis):
    """Translate diagnostic results into understandable messages."""

    status = diagnosis["status"]
    issues = diagnosis["issues"]
    limitations = diagnosis["limitations"]

    title = status_messages.get(
        status, "Connection check complete."
    )

    messages = []

    # Explain normal connection behavior.
    if status == "normal":

        messages.append(
            "We didn't detect any major problems "
            "in the information we collected."
        )

        if diagnosis["response_status"] == "normal":
            messages.append(
                "Your measured response time was good on average."
            )

        if session is not None and session["retransmissions"] > 0:
            messages.append(
                "Some information had to be sent again, "
                "but the rate for data-carrying packets was low."
            )

    # Explain detected connection problems.
    elif status in ["warning", "critical"]:

        for issue in issues:

            # Avoid repeating the same delivery explanation.
            if (
                issue == "retransmissions"
                and "recurring_retransmissions" in issues
            ):
                continue

            if issue in issue_messages:
                messages.append(issue_messages[issue])

        if not messages:
            messages.append(
                "We noticed unusual behavior during your connection check."
            )

    # Explain incomplete assessments.
    elif status == "insufficient_data":

        if diagnosis["response_status"] == "normal":
            messages.append(
                "Your measured response time was good on average."
            )

        for limitation in [
            "no_network_activity",
            "short_capture",
            "insufficient_tcp_data",
            "insufficient_rtt_samples"
        ]:
            if limitation in limitations:
                messages.append(limitation_messages[limitation])
                break

        if not messages:
            messages.append(
                "We need more information to fully check your connection."
            )

    # Translate limitations for the advanced details section.
    user_limitations = []

    for limitation in limitations:
        if limitation in limitation_messages:
            user_limitations.append(
                limitation_messages[limitation]
            )

    if status in ["warning", "critical"] and user_limitations:
        messages.append(
            "We were unable to check every part of your connection."
        )

    return {
        "status": status,
        "title": title,
        "summary": " ".join(messages),
        "limitations": user_limitations
    }


# Scenario-Specific Recommendations

scenario_recommendations = {
    "General internet check": (
        "Keep using your internet normally."
    ),

    "My internet feels slow": (
        "Close applications that are using the internet unnecessarily."
    ),

    "My videos keep buffering": (
        "Try lowering your video quality."
    ),

    "My calls keep freezing": (
        "Pause other videos and downloads during your call."
    ),

    "My games are lagging": (
        "Pause large downloads while gaming."
    ),

    "My downloads are slow": (
        "Pause other downloads and streaming activities."
    ),

    "My internet keeps disconnecting": (
        "Check whether other devices are also losing their connection."
    )
}


# Recommendation Helper Functions

def add_recommendation(recommendations, message):
    """Add a recommendation without creating duplicate entries."""

    if message and message not in recommendations:
        recommendations.append(message)


def get_connection_recommendation(connection_type):
    """Return troubleshooting advice for the selected connection."""

    connection_type = connection_type.strip().lower()

    if connection_type in ["wifi", "wi-fi", "wireless"]:
        return "Move closer to your Wi-Fi router."

    if connection_type in ["ethernet", "wired"]:
        return "Make sure your Ethernet cable is securely connected."

    return "Check that your device is connected to the correct network."


# Network Recommendation Engine

def generate_recommendations(
    diagnosis,
    scenario="General internet check",
    connection_type="Wi-Fi"
):
    """Generate troubleshooting steps based on diagnostic findings."""

    status = diagnosis["status"]
    issues = diagnosis["issues"]
    limitations = diagnosis["limitations"]

    recommendations = []

    scenario_advice = scenario_recommendations.get(
        scenario,
        scenario_recommendations["General internet check"]
    )

    connection_advice = get_connection_recommendation(
        connection_type
    )

    # Incomplete connection assessment
    if status == "insufficient_data":

        if "no_network_activity" in limitations:

            add_recommendation(
                recommendations,
                "Make sure the selected connection is the one you are using."
            )

            add_recommendation(
                recommendations,
                "Try opening a website to check your connection."
            )

        elif "short_capture" in limitations:

            add_recommendation(
                recommendations,
                "Let the internet check run for at least 30 seconds."
            )

        else:

            add_recommendation(
                recommendations,
                "Open a few websites or play a video to generate more activity."
            )

        add_recommendation(
            recommendations,
            "Run another check while using your internet."
        )

        return recommendations[:3]

    # No significant issues detected
    if status == "normal":

        if scenario == "General internet check":

            add_recommendation(
                recommendations,
                "Keep using your internet normally."
            )

            add_recommendation(
                recommendations,
                "Run another check if you notice connection problems."
            )

        else:

            add_recommendation(
                recommendations,
                "Run a longer check while the problem is happening."
            )

            add_recommendation(
                recommendations,
                scenario_advice
            )

            add_recommendation(
                recommendations,
                "Check whether the problem happens on other devices too."
            )

        return recommendations[:3]

    # Delivery reliability issues
    if (
        "retransmissions" in issues
        or "recurring_retransmissions" in issues
    ):
        add_recommendation(
            recommendations,
            connection_advice
        )

    # Slow or inconsistent response times
    if (
        "high_response_time" in issues
        or "inconsistent_response_time" in issues
    ):
        if scenario == "General internet check":

            add_recommendation(
                recommendations,
                "Pause large downloads and unnecessary internet activity."
            )

        else:

            add_recommendation(
                recommendations,
                scenario_advice
            )

        add_recommendation(
            recommendations,
            connection_advice
        )

    # Add advice related to the user's selected problem.
    if scenario != "General internet check":

        add_recommendation(
            recommendations,
            scenario_advice
        )

    # Additional troubleshooting for significant issues.
    if status == "critical" and len(recommendations) < 2:

        add_recommendation(
            recommendations,
            "Check whether other devices are having the same problem."
        )

    # Provide a fallback if no specific recommendation was generated.
    if not recommendations:

        add_recommendation(
            recommendations,
            connection_advice
        )

    # Reserve the final recommendation for a follow-up check.
    recommendations = recommendations[:2]

    add_recommendation(
        recommendations,
        "Run another check to see if things improve."
    )

    return recommendations


# Display Helper Functions

def format_measurement(value, unit, decimals=2):
    """Format measurements and handle unavailable values."""

    if pd.isna(value):
        return "Not available"

    return f"{value:.{decimals}f} {unit}"


def get_consistency_label(status):
    """Translate response consistency into simple terms."""

    labels = {
        "normal": "Steady",
        "warning": "Unsteady",
        "critical": "Very unsteady",
        "unavailable": "Not enough information"
    }

    return labels.get(status, "Not available")


# Standalone Session Analysis Test

if __name__ == "__main__":

    duration = 5
    capture_count = 6
    history = []

    scenario = "My videos keep buffering"

    # Locate an available network adapter.
    adapter = find_adapter("Wi-Fi")

    if adapter is None:
        adapter = find_adapter("Ethernet")

    if adapter is None:
        print("No supported network adapter was found.")
        raise SystemExit(1)

    interface = adapter["device_id"]
    connection_type = adapter["connection_type"]

    print("Starting network monitoring session...", flush=True)
    print(f"Selected problem: {scenario}")
    print(f"Connection type: {connection_type}")
    print(f"Network adapter: {adapter['name']}")
    print(f"Monitoring time: {duration * capture_count} seconds")

    # Collect network measurements.
    for i in range(capture_count):

        print(
            f"\nChecking connection ({i + 1}/{capture_count})...",
            flush=True
        )

        raw_data = capture_packets(
            interface=interface,
            duration=duration
        )

        metrics = analyze_packets(raw_data, duration)

        history.append({
            "capture_duration": duration,
            **metrics
        })

        print(f"Packets captured: {metrics['total_packets']}")

    # Analyze the completed monitoring session.
    session = analyze_session(history)
    diagnosis = diagnose_session(session)

    explanation = generate_explanation(
        session,
        diagnosis
    )

    recommendations = generate_recommendations(
        diagnosis,
        scenario,
        connection_type
    )

    # Display the connection assessment.
    print("\nInternet Health Results")
    print(explanation["title"])

    print("\nWhat's happening?")
    print(explanation["summary"])

    print("\nWhat should I do?")

    for i, recommendation in enumerate(recommendations, start=1):
        print(f"{i}. {recommendation}")

    # Display the four main network measurements.
    print("\nConnection Details")

    # TCP retransmissions
    print("\nInformation Sent Again (TCP Retransmissions)")

    print(
        f"Total packets resent: "
        f"{session['retransmissions']}"
    )

    print(
        f"Data-carrying packets resent: "
        f"{session['data_retransmissions']}"
    )

    print(
        "TCP data retransmission rate: "
        + format_measurement(
            session["data_retransmission_rate"], "%"
        )
    )

    print("General guide: Below 1%")

    # Round-trip time
    print("\nResponse Time (RTT)")

    print(
        "Average: "
        + format_measurement(session["avg_rtt_ms"], "ms")
    )

    print(
        "Fastest: "
        + format_measurement(session["min_rtt_ms"], "ms")
    )

    print(
        "Slowest: "
        + format_measurement(session["max_rtt_ms"], "ms")
    )

    print("General guide: Below 50 ms")

    print(
        "Response consistency: "
        + get_consistency_label(diagnosis["consistency_status"])
    )

    # Throughput
    print("\nData Moving (Throughput)")

    print(
        "Average: "
        + format_measurement(
            session["avg_throughput_mbps"], "Mbps", 4
        )
    )

    print("This measures current data usage, not maximum internet speed.")

    # Packet interarrival time
    print("\nTime Between Deliveries (Packet Interarrival Time)")

    print(
        "Average: "
        + format_measurement(
            session["avg_interarrival_ms"], "ms"
        )
    )

    print("Normal timing depends on your internet activity.")

    # Display basic monitoring session information.
    print("\nMonitoring Summary")

    print(
        f"Total packets captured: "
        f"{session['total_packets']:,}"
    )

    print(
        f"Total capture time: "
        f"{session['total_capture_time']} seconds"
    )

    if explanation["limitations"]:

        print("\nAdditional Information")

        for limitation in explanation["limitations"]:
            print(f"- {limitation}")

    print("\nReference ranges are preliminary guidelines.")
    print("Response time is based on captured TCP acknowledgments.")
    print("These are suggested troubleshooting steps, not confirmed causes.")

    print("\nNetwork monitoring session complete.")
