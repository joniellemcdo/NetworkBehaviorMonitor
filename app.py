import html
import os
import shutil
import time
import streamlit as st
import pandas as pd
import plotly.express as px

from datetime import datetime
from network_capture import capture_packets, get_supported_adapters, TSHARK_PATH
from demo_data import demo_conditions, generate_demo_packets

from network_analysis import (
    analyze_packets,
    analyze_session,
    diagnose_session,
    generate_explanation,
    generate_recommendations,
    scenario_recommendations,
    format_measurement,
    get_consistency_label
)


# Page Configuration
st.set_page_config(
    page_title="Internet Health Monitor",
    page_icon="🌐",
    layout="centered"
)


# Dashboard Styling
st.html("""
<style>
.stApp {
    background: radial-gradient(
        ellipse at 50% 0%,
        #e8eaff 0%,
        #f7f8fc 48%,
        #f7f8fc 100%
    );
    color: #17213a;
}

.block-container {
    max-width: 900px;
    padding-top: 2.5rem;
    padding-bottom: 3rem;
}

[data-testid="stHeader"] {
    background: transparent;
}

.stApp h1,
.stApp h2,
.stApp h3,
.stApp p,
.stApp label {
    color: #17213a;
}

[data-testid="stCaptionContainer"] p {
    color: #52617a;
}

.brand {
    text-align: center;
    color: #5755bd;
    font-size: 13px;
    font-weight: 750;
    letter-spacing: 2px;
    margin-bottom: 12px;
}

.hero {
    text-align: center;
    margin-bottom: 30px;
}

.hero h1 {
    font-size: clamp(30px, 5vw, 44px);
    letter-spacing: -1.8px;
    margin: 0;
}

.hero p {
    color: #52617a;
    margin: 8px 0;
}

.mode-card {
    background: white;
    border: 1px solid #e3e7f1;
    border-radius: 22px;
    padding: 26px;
    min-height: 350px;
    box-shadow: 0 10px 30px #3544750d;
    margin-bottom: 12px;
}

.mode-card h2 {
    font-size: 25px;
    margin: 18px 0 10px;
}

.mode-card p {
    color: #52617a;
    font-size: 15px;
    line-height: 1.6;
}

.mode-card ul {
    padding-left: 20px;
    color: #35415a;
    font-size: 14px;
    line-height: 2.1;
}

.mode-icon {
    display: grid;
    place-items: center;
    width: 60px;
    height: 60px;
    border-radius: 16px;
}

.mode-icon svg {
    width: 32px;
    height: 32px;
    fill: none;
    stroke: currentColor;
    stroke-width: 1.8;
    stroke-linecap: round;
    stroke-linejoin: round;
}

.demo-icon {
    background: #eeedff;
    color: #5755bd;
}

.live-icon {
    background: #e1f6ec;
    color: #087c55;
}

.mode-note {
    color: #52617a;
    font-size: 12px;
    font-weight: 600;
    margin-top: 16px;
}

.mode-banner {
    background: #eeedff;
    border: 1px solid #dcd9ff;
    border-radius: 12px;
    padding: 14px 18px;
    color: #5149bd;
    margin-bottom: 18px;
    font-size: 14px;
}

.live-banner {
    background: #e1f6ec;
    border-color: #c6eadb;
    color: #087c55;
}

.health {
    background: white;
    border: 1px solid #e3e7f1;
    border-radius: 26px;
    padding: 30px 22px;
    text-align: center;
    box-shadow: 0 12px 40px #3544750d;
    margin: 12px 0 20px;
}

.orbit {
    width: 128px;
    height: 128px;
    border-radius: 50%;
    margin: 0 auto 18px;
    display: grid;
    place-items: center;
    border: 9px solid var(--tint);
    background: var(--tint);
    box-shadow: inset 0 0 0 5px white;
}

.orbit svg {
    width: 60px;
    height: 60px;
    stroke: var(--accent);
    fill: none;
    stroke-width: 2;
    stroke-linecap: round;
    stroke-linejoin: round;
}

.orbit.live {
    animation: pulse 1.8s infinite;
}

@keyframes pulse {
    50% {
        box-shadow:
            inset 0 0 0 5px white,
            0 0 0 10px #6257d51a;
    }
}

@media (prefers-reduced-motion: reduce) {
    .orbit.live {
        animation: none;
    }
}

.health .eyebrow {
    font-size: 12px;
    letter-spacing: 1.5px;
    font-weight: 750;
    color: var(--accent);
    text-transform: uppercase;
}

.health h2 {
    font-size: 25px;
    line-height: 1.3;
    margin: 8px 0;
}

.health p {
    color: #52617a;
    max-width: 540px;
    margin: 8px auto 0;
    line-height: 1.6;
}

.advice {
    display: flex;
    align-items: center;
    gap: 14px;
    background: white;
    border: 1px solid #e3e7f1;
    border-radius: 16px;
    padding: 16px;
    margin: 8px 0;
    color: #17213a;
}

.advice span {
    flex-shrink: 0;
    display: grid;
    place-items: center;
    width: 34px;
    height: 34px;
    border-radius: 12px;
    background: #eeedff;
    color: #5149bd;
    font-weight: 750;
}

.stButton button {
    border-radius: 12px;
    min-height: 46px;
    font-weight: 650;
}

.stButton button[kind="primary"] {
    background: linear-gradient(
        110deg, #385bd8, #7354d8
    );
    border: 0;
    color: white;
}

.stButton button[kind="primary"] p {
    color: white;
}

[data-baseweb="select"] > div {
    background: white;
    color: #17213a;
    border-radius: 12px;
}

[data-baseweb="select"] input {
    color: #17213a;
}

[data-testid="stMetric"] {
    background: white;
    border: 1px solid #e3e7f1;
    border-radius: 16px;
    padding: 15px;
}

[data-testid="stMetricLabel"] {
    color: #17213a;
}

[data-testid="stMetricValue"],
[data-testid="stMetricValue"] > div {
    font-size: 25px !important;
    white-space: normal !important;
    overflow: visible !important;
    text-overflow: unset !important;
    color: #17213a;
}

[data-testid="stExpander"] {
    background: white;
    border-radius: 14px;
}

[data-testid="stExpander"] summary {
    color: #17213a;
}
</style>
""")


# Session State Initialization
defaults = {
    "page": "home",
    "monitoring": False,
    "completed": False,
    "history": [],
    "error": None,
    "show_advanced": False,
    "target_duration": 30,
    "selected_adapter": None,
    "selected_scenario": "General internet check",
    "selected_condition": "Healthy Connection",
    "capture_interval": 5,
    "stopped_manually": False
}

for key, value in defaults.items():
    if key not in st.session_state:
        st.session_state[key] = value


# Monitoring Settings
modes = {
    "Quick Check (30 seconds)": 30,
    "Extended Check (2 minutes)": 120,
    "Continuous Monitoring": 0
}

demo_modes = {
    "Quick Demo (30 simulated seconds)": 30,
    "Extended Demo (2 simulated minutes)": 120
}


# Check Local Capture Availability
def live_capture_available():
    return (
        os.name == "nt"
        and os.path.isfile(TSHARK_PATH)
        and os.environ.get("DEMO_ONLY", "0") != "1"
    )


# Monitoring Control Functions
def reset_check():
    st.session_state.update(
        monitoring=False,
        completed=False,
        history=[],
        error=None,
        show_advanced=False,
        selected_adapter=None,
        stopped_manually=False
    )


def change_page(page):
    reset_check()
    st.session_state.page = page


def start_monitoring(
    target,
    adapter,
    scenario,
    interval,
    condition=None
):
    reset_check()

    st.session_state.update(
        monitoring=True,
        target_duration=target,
        selected_adapter=adapter,
        selected_scenario=scenario,
        capture_interval=interval
    )

    if condition is not None:
        st.session_state.selected_condition = condition


def stop_monitoring(manual=True):
    st.session_state.update(
        monitoring=False,
        completed=True,
        stopped_manually=manual
    )


def continue_monitoring():
    st.session_state.update(
        monitoring=True,
        completed=False,
        target_duration=0,
        stopped_manually=False,
        error=None
    )


def toggle_advanced():
    st.session_state.show_advanced = (
        not st.session_state.show_advanced
    )


# General Helper Functions
def capture_time():
    return sum(
        item["capture_duration"]
        for item in st.session_state.history
    )


def format_time(seconds):
    seconds = max(0, int(seconds))
    minutes, seconds = divmod(seconds, 60)

    if minutes:
        return f"{minutes}m {seconds:02d}s"

    return f"{seconds} seconds"


@st.cache_data(ttl=15)
def load_adapters():
    return get_supported_adapters()


# Visual Connection Status
status_styles = {
    "ready": (
        "#5149bd", "#eeedff", "Ready to check"
    ),
    "live": (
        "#5149bd", "#eeedff", "Checking your connection"
    ),
    "normal": (
        "#087c55", "#e1f6ec", "Looking good"
    ),
    "warning": (
        "#a35c08", "#fff1d9", "Needs attention"
    ),
    "critical": (
        "#b42335", "#ffe7eb", "Connection problems"
    ),
    "insufficient_data": (
        "#52617a", "#edf0f6", "More information needed"
    )
}


def health_card(status, title, description):
    accent, tint, label = status_styles.get(
        status,
        status_styles["insufficient_data"]
    )

    live_class = "live" if status == "live" else ""

    st.html(f"""
    <div class="health"
         style="--accent:{accent}; --tint:{tint};">

        <div class="orbit {live_class}">
            <svg viewBox="0 0 24 24" aria-hidden="true">
                <path d="M2 8a16 16 0 0 1 20 0
                         M5 12a11 11 0 0 1 14 0
                         M8.5 16a5.5 5.5 0 0 1 7 0">
                </path>
                <circle cx="12" cy="20" r="1"
                        fill="{accent}" stroke="none">
                </circle>
            </svg>
        </div>

        <div class="eyebrow">
            {html.escape(label)}
        </div>

        <h2>{html.escape(title)}</h2>
        <p>{html.escape(description)}</p>
    </div>
    """)


def recommendation_card(number, recommendation):
    recommendation = recommendation.replace(
        "Wi-Fi router.",
        "Wi-Fi router or hotspot."
    )

    st.html(f"""
    <div class="advice">
        <span>{number}</span>
        <div>{html.escape(recommendation)}</div>
    </div>
    """)


def show_header():
    st.html("""
    <div class="hero">
        <div class="brand">
            INTERNET HEALTH MONITOR
        </div>
        <h1>How’s your internet doing?</h1>
        <p>
            Understand your connection.
            Know what to do next.
        </p>
    </div>
    """)


# Home Page
def show_home():
    show_header()

    st.markdown(
        "#### Choose how you'd like to get started"
    )

    demo_col, live_col = st.columns(2, gap="medium")

    with demo_col:
        st.html("""
        <div class="mode-card">
            <div class="mode-icon demo-icon">
                <svg viewBox="0 0 24 24">
                    <circle cx="12" cy="12" r="10">
                    </circle>
                    <path d="M10 8l6 4-6 4z">
                    </path>
                </svg>
            </div>

            <h2>Demo Mode</h2>

            <p>
                Explore how the application works using
                simulated network conditions.
            </p>

            <ul>
                <li>No installation required</li>
                <li>Four network conditions</li>
                <li>Interactive results and graphs</li>
                <li>Troubleshooting recommendations</li>
            </ul>

            <div class="mode-note">
                AVAILABLE ON ANY DEVICE
            </div>
        </div>
        """)

        st.button(
            "Explore Demo →",
            type="primary",
            use_container_width=True,
            on_click=change_page,
            args=("demo",)
        )

    with live_col:
        st.html("""
        <div class="mode-card">
            <div class="mode-icon live-icon">
                <svg viewBox="0 0 24 24">
                    <path d="M2 12h4l4-8 4 16 4-8h4">
                    </path>
                </svg>
            </div>

            <h2>Live Monitoring</h2>

            <p>
                Check your actual internet connection
                and identify potential network problems.
            </p>

            <ul>
                <li>Real-time network monitoring</li>
                <li>Wireshark integration</li>
                <li>Personalized diagnostics</li>
                <li>Live performance measurements</li>
            </ul>

            <div class="mode-note">
                LOCAL INSTALLATION REQUIRED
            </div>
        </div>
        """)

        st.button(
            "Live Internet Check →",
            use_container_width=True,
            on_click=change_page,
            args=("live",)
        )

    st.divider()

    st.caption(
        "Internet Health Monitor | "
        "Real-Time Network Behavior Monitor | "
        "CIS 554"
    )


# Advanced Measurement Definitions
metrics = [
    (
        "Information Sent Again",
        "TCP Retransmissions",
        "data_retransmission_rate",
        "data_retransmission_rate",
        "%",
        2,
        "#dc6262",
        "How often data-carrying TCP packets "
        "had to be sent again.",
        "Below 1%: good. "
        "1–5%: possible delivery problems. "
        "Above 5%: significant delivery problems."
    ),
    (
        "Response Time",
        "Round-Trip Time (RTT)",
        "avg_rtt_ms",
        "avg_rtt_ms",
        "ms",
        2,
        "#5265d9",
        "How long it takes information to get a response, "
        "based on TCP acknowledgments.",
        "Below 20 ms: excellent. "
        "20 to under 50 ms: good. "
        "50–100 ms: fair. "
        "Above 100 ms: slow."
    ),
    (
        "Data Moving",
        "Throughput",
        "avg_throughput_mbps",
        "throughput_mbps",
        "Mbps",
        4,
        "#169b82",
        "How much information is moving through "
        "your connection each second.",
        "Approximate activity requirements: "
        "web browsing 1–5 Mbps; "
        "HD video 3–10 Mbps; "
        "video calls 1–5 Mbps; "
        "4K video 15–25+ Mbps. "
        "Observed data usage is not maximum internet speed."
    ),
    (
        "Time Between Deliveries",
        "Packet Interarrival Time",
        "avg_interarrival_ms",
        "avg_interarrival_ms",
        "ms",
        2,
        "#d78b35",
        "How long we wait between pieces of information "
        "moving through the connection.",
        "There is no single normal number. "
        "Timing depends on internet activity. "
        "Longer gaps are common when idle."
    )
]


# Advanced Network Results
def show_advanced(session, diagnosis, is_demo):
    if session is None:
        st.info(
            "Start a connection check to see detailed results."
        )
        return

    st.subheader("Detailed results")

    if is_demo:
        st.caption(
            "Measurements from simulated network activity."
        )
    else:
        st.caption(
            "Measurements from the entire monitoring session."
        )

    for (
        name,
        technical,
        session_key,
        history_key,
        unit,
        decimals,
        color,
        description,
        guide
    ) in metrics:

        st.metric(
            name,
            format_measurement(
                session[session_key],
                unit,
                decimals
            )
        )

        st.caption(technical)
        st.write(description)

        if session_key == "data_retransmission_rate":
            col1, col2 = st.columns(2)

            col1.metric(
                "Total TCP packets resent",
                f"{session['retransmissions']:,}"
            )

            col2.metric(
                "Data packets resent",
                f"{session['data_retransmissions']:,}"
            )

            st.caption(
                "The retransmission percentage is based "
                "on data-carrying TCP packets."
            )

        elif session_key == "avg_rtt_ms":
            col1, col2 = st.columns(2)

            col1.metric(
                "Fastest response",
                format_measurement(
                    session["min_rtt_ms"], "ms"
                )
            )

            col2.metric(
                "Slowest response",
                format_measurement(
                    session["max_rtt_ms"], "ms"
                )
            )

            st.write(
                "**Response consistency:** "
                + get_consistency_label(
                    diagnosis["consistency_status"]
                )
            )

        st.caption("General guide: " + guide)
        st.divider()

    # Historical graphs
    st.subheader("Connection history")

    st.caption(
        "See how the connection changed throughout the check."
    )

    history = pd.DataFrame(st.session_state.history)

    if not history.empty:
        history["elapsed_seconds"] = (
            history["capture_duration"].cumsum()
        )

        for (
            name,
            technical,
            session_key,
            history_key,
            unit,
            decimals,
            color,
            description,
            guide
        ) in metrics:

            x_key = (
                "elapsed_seconds" if is_demo else "timestamp"
            )

            x_label = (
                "Simulated time (seconds)"
                if is_demo else "Time"
            )

            fig = px.line(
                history,
                x=x_key,
                y=history_key,
                markers=True,
                title=name,
                labels={
                    x_key: x_label,
                    history_key: unit
                }
            )

            fig.update_traces(
                line_color=color,
                line_width=3,
                marker_size=6,
                connectgaps=False
            )

            fig.update_layout(
                template="plotly_white",
                height=270,
                margin=dict(l=15, r=15, t=45, b=15),
                hovermode="x unified",
                paper_bgcolor="white",
                plot_bgcolor="white",
                font_color="#17213a",
                showlegend=False
            )

            if not is_demo:
                fig.update_xaxes(tickformat="%H:%M:%S")

            fig.update_yaxes(
                rangemode="tozero",
                gridcolor="#edf0f6"
            )

            st.plotly_chart(
                fig,
                use_container_width=True,
                key=history_key + "_graph"
            )

    # Session summary
    st.subheader("Monitoring summary")

    packet_label = (
        "Total simulated packets"
        if is_demo else "Total packets captured"
    )

    summary_fields = [
        (packet_label, "total_packets"),
        ("Total TCP packets", "tcp_packets"),
        ("TCP data packets", "tcp_data_packets"),
        ("Total packets resent", "retransmissions"),
        ("Response time measurements", "rtt_samples"),
        ("Recorded measurements", "total_captures")
    ]

    for label, key in summary_fields:
        st.write(f"**{label}:** {session[key]:,}")

    duration_label = (
        "Simulated duration"
        if is_demo else "Total capture time"
    )

    st.write(
        f"**{duration_label}:** "
        + format_time(session["total_capture_time"])
    )

    if is_demo:
        st.write(
            "**Network condition:** "
            + st.session_state.selected_condition
        )

        st.write("**Data source:** Synthetic demonstration data")

    else:
        adapter = st.session_state.selected_adapter

        if adapter:
            st.write(
                "**Connection type:** "
                + adapter["connection_type"]
            )

            st.write(
                "**Network adapter:** "
                + adapter["name"]
            )

    explanation = generate_explanation(session, diagnosis)

    if explanation["limitations"]:
        st.subheader("Additional information")

        for limitation in explanation["limitations"]:
            st.write("- " + limitation)

    st.divider()
    st.subheader("Understanding the units")

    st.markdown("""
**Packets:** Small pieces of information traveling
through a network.

**ms (milliseconds):** A very small amount of time.
There are 1,000 milliseconds in one second.

**Mbps (megabits per second):** How much data moves
through a connection each second.

**% (percentage):** The portion of measured TCP data
packets that had to be sent again.
""")

    st.caption(
        "Reference ranges are preliminary guidelines. "
        "TCP response time is not necessarily end-to-end "
        "internet latency. Observed throughput does not "
        "represent maximum internet speed."
    )

    if is_demo:
        st.caption(
            "Simulated measurements are for demonstration "
            "purposes and are not experimental results."
        )
    else:
        st.caption(
            "Measurements may include local network traffic. "
            "Separate capture intervals may miss traffic "
            "between captures."
        )


# Local Installation Information
def show_installation_info():
    health_card(
        "ready",
        "Live monitoring requires local setup",
        "The hosted website cannot access network packets "
        "or Wireshark on your computer."
    )

    st.subheader("How to use Live Monitoring")

    st.markdown("""
1. Download the Internet Health Monitor source code.
2. Install Python on your Windows computer.
3. Install Wireshark, including Npcap and TShark.
4. Install the required Python packages.
5. Launch the application locally.
""")

    st.code(
        "python -m pip install -r requirements.txt\n"
        "python -m streamlit run app.py",
        language="bash"
    )

    st.info(
        "The downloadable installation package will be "
        "provided with the completed project."
    )

    st.button(
        "Explore Demo Instead",
        type="primary",
        use_container_width=True,
        on_click=change_page,
        args=("demo",)
    )


# Monitoring Dashboard
def show_monitoring_page():
    is_demo = st.session_state.page == "demo"

    st.button(
        "← Back to Home",
        on_click=change_page,
        args=("home",)
    )

    show_header()

    if is_demo:
        st.html("""
        <div class="mode-banner">
            <strong>Demo Mode</strong><br>
            You are exploring simulated network conditions,
            not your actual internet connection.
        </div>
        """)

    else:
        if not live_capture_available():
            show_installation_info()
            return

        st.html("""
        <div class="mode-banner live-banner">
            <strong>Live Monitoring</strong><br>
            Measurements are collected from the selected
            network adapter on this computer.
        </div>
        """)

    locked = (
        st.session_state.monitoring
        or st.session_state.completed
    )

    selected = None
    condition = None
    saved = st.session_state.selected_adapter

    # Demo condition selection
    if is_demo:
        condition = st.selectbox(
            "Select a network condition",
            list(demo_conditions),
            disabled=locked,
            key="demo_condition"
        )

        descriptions = {
            "Healthy Connection":
                "Fast, stable responses with few delivery problems.",
            "Unstable Connection":
                "Occasional delays and inconsistent responses.",
            "Poor Connection":
                "Frequent delivery problems and slow responses.",
            "Limited Network Activity":
                "Too little network activity for a reliable assessment."
        }

        st.caption(descriptions[condition])

    scenario = st.selectbox(
        "What problem are you having?",
        list(scenario_recommendations),
        disabled=locked,
        key="demo_scenario" if is_demo else "live_scenario"
    )

    # Connection settings
    if is_demo:
        with st.expander("Demo settings"):
            mode = st.radio(
                "How long should we simulate?",
                list(demo_modes),
                disabled=st.session_state.monitoring
            )

            st.caption(
                "The demo runs faster than a real network check."
            )

        target = demo_modes[mode]
        interval = 5

    else:
        try:
            adapters = load_adapters()

        except Exception as error:
            adapters = []
            st.error(
                f"Could not detect network adapters: {error}"
            )

        if locked and saved:
            if not any(
                adapter["device_id"] == saved["device_id"]
                for adapter in adapters
            ):
                adapters.append(saved)

        adapters = sorted(
            adapters,
            key=lambda adapter:
                adapter["connection_type"] != "Wi-Fi"
        )

        lookup = {
            adapter["device_id"]: adapter
            for adapter in adapters
        }

        with st.expander("Connection settings"):
            if lookup:
                ids = list(lookup)

                index = (
                    ids.index(saved["device_id"])
                    if saved and saved["device_id"] in ids
                    else 0
                )

                selected_id = st.selectbox(
                    "How are you connected?",
                    ids,
                    index=index,
                    format_func=lambda device_id: (
                        f"{lookup[device_id]['connection_type']}"
                        f" — {lookup[device_id]['name']}"
                    ),
                    disabled=locked
                )

                selected = lookup[selected_id]

                st.caption(
                    "For a wireless phone hotspot, choose Wi-Fi."
                )

            else:
                st.warning(
                    "No supported network adapter found."
                )

            if st.button(
                "Refresh network connections",
                disabled=locked
            ):
                load_adapters.clear()
                st.rerun()

            mode = st.radio(
                "How long should we check?",
                list(modes),
                disabled=st.session_state.monitoring
            )

            interval = st.slider(
                "Update results every (seconds)",
                min_value=5,
                max_value=30,
                value=5,
                step=5,
                disabled=st.session_state.monitoring
            )

        target = modes[mode]

    # Monitoring buttons
    if st.session_state.monitoring:
        st.button(
            "Stop Check",
            on_click=stop_monitoring,
            use_container_width=True
        )

    elif st.session_state.completed:
        st.button(
            "Run Demo Again" if is_demo else "Check Again",
            type="primary",
            use_container_width=True,
            disabled=not is_demo and saved is None,
            on_click=start_monitoring,
            args=(
                target,
                saved,
                st.session_state.selected_scenario,
                interval,
                st.session_state.selected_condition
                if is_demo else None
            )
        )

        if is_demo:
            st.button(
                "New Demo / Change Condition",
                on_click=reset_check,
                use_container_width=True
            )

        else:
            col1, col2 = st.columns(2)

            col1.button(
                "Continue Monitoring",
                on_click=continue_monitoring,
                use_container_width=True,
                disabled=saved is None
            )

            col2.button(
                "New Check / Change Problem",
                on_click=reset_check,
                use_container_width=True
            )

    else:
        st.button(
            "Run Demo Check" if is_demo else "Check My Internet",
            type="primary",
            use_container_width=True,
            disabled=not is_demo and selected is None,
            on_click=start_monitoring,
            args=(
                target,
                selected,
                scenario,
                interval,
                condition
            )
        )

        if is_demo:
            st.caption(
                f"Simulates {format_time(target)} "
                "of network activity."
            )

        elif target == 0:
            st.caption("Runs until stopped.")

        else:
            st.caption(
                f"Collects {format_time(target)} "
                "of network activity. "
                "Processing may take longer."
            )

    # Update demo results faster than live captures
    refresh_interval = (
        1 if is_demo
        else st.session_state.capture_interval
    )

    @st.fragment(
        run_every=refresh_interval
        if st.session_state.monitoring else None
    )
    def dashboard():

        if st.session_state.monitoring:
            target = st.session_state.target_duration
            elapsed = capture_time()

            if target and elapsed >= target:
                stop_monitoring(False)
                st.rerun()

            if is_demo:
                health_card(
                    "live",
                    "Running your demo check…",
                    "Simulating network activity and "
                    "looking for connection problems."
                )

            else:
                health_card(
                    "live",
                    "Checking your internet…",
                    "Keep using your internet normally "
                    "while we look for connection problems."
                )

            progress = (
                st.progress(min(1.0, elapsed / target))
                if target else None
            )

            countdown = st.empty()
            count = st.empty()

            def update_progress():
                elapsed_now = capture_time()

                if progress is not None:
                    progress.progress(
                        min(1.0, elapsed_now / target)
                    )

                if target:
                    remaining = max(0, target - elapsed_now)

                    countdown.caption(
                        format_time(remaining)
                        + (
                            " of simulated time remaining"
                            if is_demo
                            else " of capture time remaining"
                        )
                    )

                else:
                    countdown.caption(
                        "Capture time: "
                        + format_time(elapsed_now)
                    )

                packet_count = sum(
                    item["total_packets"]
                    for item in st.session_state.history
                )

                packet_label = (
                    "Simulated packets"
                    if is_demo else "Packets collected"
                )

                count.caption(
                    f"{packet_label}: {packet_count:,}"
                )

            update_progress()

            duration = (
                min(
                    st.session_state.capture_interval,
                    target - elapsed
                )
                if target
                else st.session_state.capture_interval
            )

            try:
                if is_demo:
                    raw = generate_demo_packets(
                        st.session_state.selected_condition,
                        duration=duration,
                        seed=42 + len(st.session_state.history)
                    )

                else:
                    adapter = st.session_state.selected_adapter

                    if adapter is None:
                        raise RuntimeError(
                            "No network adapter was selected."
                        )

                    with st.spinner(
                        "Collecting network activity…"
                    ):
                        raw = capture_packets(
                            interface=adapter["device_id"],
                            duration=duration
                        )

                result = analyze_packets(raw, duration)

                st.session_state.history.append({
                    "timestamp": datetime.now(),
                    "capture_duration": duration,
                    **result
                })

                st.session_state.error = None

            except Exception as error:
                st.session_state.update(
                    error=str(error),
                    monitoring=False,
                    completed=False
                )

                st.rerun()

            update_progress()

            session = analyze_session(
                st.session_state.history
            )

            if not session["total_packets"]:
                st.warning(
                    "No network activity detected yet."
                )

            else:
                diagnosis = diagnose_session(session)

                messages = {
                    "normal":
                        "The connection looks good so far.",
                    "warning":
                        "Possible connection issues detected.",
                    "critical":
                        "Possible significant connection issues detected.",
                    "insufficient_data":
                        "Still collecting information."
                }

                st.caption(
                    messages.get(
                        diagnosis["status"],
                        "Analyzing connection."
                    )
                )

            if target and capture_time() >= target:
                stop_monitoring(False)
                st.rerun()

        elif st.session_state.completed:

            if not st.session_state.history:
                health_card(
                    "insufficient_data",
                    "We need more information",
                    "The check ended before measurements "
                    "could be collected."
                )
                return

            session = analyze_session(
                st.session_state.history
            )

            diagnosis = diagnose_session(session)

            explanation = generate_explanation(
                session,
                diagnosis
            )

            health_card(
                diagnosis["status"],
                explanation["title"],
                explanation["summary"]
            )

            completion_message = (
                "Check stopped"
                if st.session_state.stopped_manually
                else "Check complete"
            )

            duration_text = format_time(capture_time())

            if is_demo:
                duration_text += " simulated"

            st.caption(
                completion_message + " · " + duration_text
            )

            if is_demo:
                st.info(
                    "These results describe the selected "
                    "simulated condition, not your actual "
                    "internet connection."
                )

            st.subheader("What should I do?")

            adapter = st.session_state.selected_adapter

            connection_type = (
                "Wi-Fi" if is_demo
                else adapter["connection_type"]
                if adapter else "Unknown"
            )

            recommendations = generate_recommendations(
                diagnosis,
                st.session_state.selected_scenario,
                connection_type
            )

            if is_demo:
                st.caption(
                    "Example recommendations for someone "
                    "experiencing this network condition."
                )

            for i, recommendation in enumerate(
                recommendations,
                start=1
            ):
                recommendation_card(i, recommendation)

            st.caption(
                "Suggested troubleshooting steps, "
                "not confirmed causes."
            )

        elif st.session_state.error:
            st.error(
                "We could not complete the check. "
                "Please try again."
            )

            st.caption(st.session_state.error)

        else:
            if is_demo:
                health_card(
                    "ready",
                    "Ready to explore?",
                    "Choose a simulated network condition "
                    "and start your demo check."
                )

            else:
                health_card(
                    "ready",
                    "Let’s check your connection",
                    "Choose what is happening, then start "
                    "your internet check."
                )

        if st.session_state.history:
            st.divider()

            st.button(
                "Hide Advanced Details"
                if st.session_state.show_advanced
                else "View Advanced Details",
                on_click=toggle_advanced,
                use_container_width=True
            )

            if st.session_state.show_advanced:
                session = analyze_session(
                    st.session_state.history
                )

                diagnosis = diagnose_session(session)

                show_advanced(
                    session,
                    diagnosis,
                    is_demo
                )

    dashboard()


# Application Navigation
if st.session_state.page == "home":
    show_home()

else:
    show_monitoring_page()
