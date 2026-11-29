import pandas as pd
import random
from datetime import datetime, timedelta
from network_analysis import analyze_packets


# Sample network conditions
demo_conditions = {
    "Healthy Connection": {
        "packets": 500,
        "retransmission_rate": 0.003,
        "rtt": 0.015,
        "variation": 0.004
    },
    "Unstable Connection": {
        "packets": 350,
        "retransmission_rate": 0.025,
        "rtt": 0.065,
        "variation": 0.035
    },
    "Poor Connection": {
        "packets": 200,
        "retransmission_rate": 0.10,
        "rtt": 0.180,
        "variation": 0.080
    },
    "Limited Network Activity": {
        "packets": 8,
        "retransmission_rate": 0,
        "rtt": 0.015,
        "variation": 0.004
    }
}


# Generate simulated packet measurements
def generate_demo_packets(condition, duration=5, seed=42):
    settings = demo_conditions[condition]
    rng = random.Random(seed)

    packet_count = max(
        1, int(settings["packets"] * duration / 5)
    )

    packets = []
    previous_time = 0

    packet_times = sorted(
        rng.uniform(0, duration)
        for _ in range(packet_count)
    )

    for i, current_time in enumerate(packet_times):
        is_tcp = rng.random() < 0.85
        has_data = is_tcp and rng.random() < 0.65

        retransmission = (
            has_data
            and rng.random() < settings["retransmission_rate"]
        )

        payload = rng.randint(100, 1460) if has_data else 0

        rtt = None

        if is_tcp and not has_data:
            rtt = max(
                0.001,
                rng.gauss(
                    settings["rtt"],
                    settings["variation"]
                )
            )

        packets.append({
            "frame.number": i + 1,
            "frame.time_relative": current_time,
            "frame.time_delta": current_time - previous_time,
            "frame.len": payload + 54,
            "tcp.stream": rng.randint(0, 5) if is_tcp else None,
            "tcp.len": payload if is_tcp else None,
            "tcp.analysis.retransmission": (
                1 if retransmission else None
            ),
            "tcp.analysis.fast_retransmission": None,
            "tcp.analysis.spurious_retransmission": None,
            "tcp.analysis.duplicate_ack": None,
            "tcp.analysis.out_of_order": None,
            "tcp.analysis.ack_rtt": rtt
        })

        previous_time = current_time

    return pd.DataFrame(packets).to_csv(index=False)


# Generate a complete demonstration session
def generate_demo_session(condition, duration=30, interval=5):
    history = []
    start_time = datetime.now()
    elapsed = 0

    while elapsed < duration:
        capture_duration = min(interval, duration - elapsed)

        raw_data = generate_demo_packets(
            condition,
            duration=capture_duration,
            seed=42 + len(history)
        )

        result = analyze_packets(raw_data, capture_duration)

        elapsed += capture_duration

        history.append({
            "timestamp": start_time + timedelta(seconds=elapsed),
            "capture_duration": capture_duration,
            **result
        })

    return history


# Test demonstration data
if __name__ == "__main__":
    from network_analysis import analyze_session, diagnose_session

    for condition in demo_conditions:
        history = generate_demo_session(condition)
        session = analyze_session(history)
        diagnosis = diagnose_session(session)

        print(f"\n{condition}")
        print(f"Packets captured: {session['total_packets']}")
        print(f"Retransmission rate: {session['data_retransmission_rate']:.2f}%")
        print(f"Average RTT: {session['avg_rtt_ms']:.2f} ms")
        print(f"Connection status: {diagnosis['status']}")
