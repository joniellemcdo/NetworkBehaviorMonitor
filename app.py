import html
import base64
from io import BytesIO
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


# Embedded ORCA logo (PNG, no extra asset file required)
ORCA_LOGO = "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"

# Page Configuration
st.set_page_config(
    page_title="ORCA Network Health Monitor",
    page_icon=BytesIO(base64.b64decode(ORCA_LOGO)),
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

.orca-logo {
    display: block;
    width: 100px;
    height: 100px;
    margin: 0 auto 12px;
}
.orca-wordmark {
    font-size: 32px;
    font-weight: 800;
    letter-spacing: 8px;
    color: #10243b;
    text-align: center;
}
.start-heading {
    text-align: center;
    font-size: 20px;
    font-weight: 650;
    margin: 0 0 18px;
}
.brand {
    text-align: center;
    color: #5755bd;
    font-size: 20px;
    font-weight: 750;
    letter-spacing: 0.3px;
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

.wifi-symbol { position: relative; width: 64px; height: 58px; }
.wifi-symbol i { position: absolute; left: 50%; transform: translateX(-50%); border: 4px solid transparent; border-top-color: var(--accent); border-radius: 50%; }
.wifi-symbol i:nth-child(1) { width: 60px; height: 60px; top: 6px; }
.wifi-symbol i:nth-child(2) { width: 42px; height: 42px; top: 18px; }
.wifi-symbol i:nth-child(3) { width: 24px; height: 24px; top: 30px; }
.wifi-symbol b { position: absolute; width: 7px; height: 7px; border-radius: 50%; background: var(--accent); left: 50%; transform: translateX(-50%); top: 46px; }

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
            <div class="wifi-symbol" aria-hidden="true"><i></i><i></i><i></i><b></b></div>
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
    st.html(f"""
    <div class="hero">
        <img class="orca-logo" src="data:image/png;base64,{ORCA_LOGO}" alt="ORCA logo">
        <div class="orca-wordmark">ORCA</div>
        <div class="brand">
            Network Health Monitor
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

    st.html("<div class='start-heading'>Choose how you'd like to get started</div>")

    demo_col, live_col = st.columns(2, gap="medium")

    with demo_col:
        st.html("""
        <div class="mode-card">
            <div class="mode-icon demo-icon">
                <img alt="" width="32" height="32" src="data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAEAAAABACAYAAACqaXHeAAAABmJLR0QA/wD/AP+gvaeTAAAJpUlEQVR4nO2baWxc1RXHf+eNF0IcZ2kJS1s+sBQKbdQilwBNk3jsODElUWj8ZiZxjWilBgEBidIFKohCSdm6gNikWi1FSohn5iVQkjYkziyEQoESEC1QaCiqBKJsJQSHkBh73umHGYPnLTPzxjMKovy/vXPPPefcc8+7y7n3wqf4FIcMpplt6evbPvlQ2iD1VmCa22aEaJynImeg+kXgZOAoYJqDdS/wusLzKLsx9LGGhuadGzZ885162lcXB3zn2w8dPdow0osSU/gaYFQpygZ9ChhozDUNrL937ms1NBOosQOi0ewZ2LkrQM4BQrWUDeSALWLLDfFN4cdrJbQmDjDN7FcN7F8CHbWQVx6SwuCHiUT4bxOWNJHKvb1bW0eGm64VkYupvMdHQV4RdI8i+/JG6BSFzwCfBxoqliPcfuBg8+rNm+fsq8J88rqrRDSa+jq2xIHjyrC+juigqGRz6F9hz78sK/KBF6NpJpsMY/rxYhuzVbQdlYXAkWXkv4RBJJHoeKqadlTlgGhP5iJEbwaafFhshXtFucuWtwctK5KrRs/8+dmGmTO1S9T+Hsi5+A+mw4JcGrfC/UF1BHSASqQnu1ZEf+rDYIvKOg3Z1yUSnbuDGlMKppk5KaR6lQq9+NitqtcmN3auDiI3gANUombmDuBCn/KnMUIXJhLtjwUxICgikcw3RPVOYJYPy+0Jq+OSSuVVPD/HIumf49/4fps9s+vdeIBkMvzI1OlT21S5EVAPllVRM3NNpfIqioComb4QuNOjaFhFzksmw8lKFdYSkUh6uSh34zEWCXJBJWNCWQfElmXb1LAf8VCyz4ClA1ZHplKD64FIJNUpKvcBLY6iYQzOKjc7lPwFenu3tqphJ3A3fvjj0HiAZLIzpaLnAs6ptRmbxJIlD08pVb+kA0ZHmtfinudVRc77ODR+DMlkZ0qQ73oUnTCp+YM1per6/gLLl6Vm2YY8iXNlJtySSHZcVo2h9UakJ3O7iF7sII9iSJvfstk3AnKG3IxrWapP2/r2T6oxzjSzLaB13X7v23/wcuAZB7kB277Rr46nQbFlmdlqqHNKs210jmV1PhrEKNPcMVUIxQVdCLwi6OVxq3NjEBlBUFgn/Bln2ww9PZHofMLJ7xkBtuGx0hNdH7Tx+WrGVYIuKhh0rCJWrCedMM2HjggqqxIkk+FHENngpKstV3rxuxwQiw0eI/AtBzlnq3FdNQaJ6FdcxggRYeTZmJnqqUZmORg5WQvYRXbAYtPMHuXiddW2QytwbW31D5YV/mc1xijiGWUCMxWxopF0stbRMLCp/QWF+x3khpDociev2zgl5qbJ72pmnVufWY9oENW7XKpUo05akQNMc9uMQg5vPF5/47/Gjloa50Q9omHqjGnbgbcc5LalS7NFydgiB4RonOekicr2Bx9sH62FUePgmRCpZTT097eNIDLoIIcOa9S54wlFjbWV2S5Jog9O1BgXDM4Esl5FtYwGUdulQ9Ezi00ZX0E4yVXBsGuWgR1DKNT074QV7hDkAuA9TybFNBh5LtqTNqvVo0bIZbtS3EbnIHiy43vUtt95qVoDSkM0boX7bUZn4RMNwBEIyWqjYWjowIvk0+kfaS3jgGMc3y/7JTBrBctaWLdoeOCBs4eBVxzkojaOc4AKjj21QF2PpcZp0rgV7g/ZudMEediH6QiEZKQn9eNgsnWvg1C0Pf7QAX19g4fjjgjvHqkTNmzqevHkUx+ah3IZ8L4Xj4ismT8/W+nZASBDDkJo8eIth499VHtm94nBhw5Yt67rfRzrZ9xpprpixbLBE194bu5OhJuBw714VHVNsHWJtjoIuS1bFn8YXeMiQBRHyCtMr1zRRKASMzMrc0boKUXneHLAm4KayY2dNwWTLc5j+KJjNOcv8B/H97Hd3VubgykMhhXLUsdFzWxG0d/gF3GCpTR+OWgeoWD7FxzkV8d/OAeTFyheCzS0tDQdD/wjiOLKoBIzs9/Pob8C9Wy4wpsGenE8WV0CpbV10onYtvPQtmhXWxQBqri2vIaKe3k8QYyMjNSt14tE2DmX7SJa1MaiCDCEx11HLYbOB35frRFeMNC/4HOwOtFeL5YlYTfRKEr1FUVAjpGdOGcClYXB5t2K4H2qXINeH8PKlbsagQUOci5Hbud4QpEDLGvRnsKdnPE4cuZM7ZqoQaUwNsInkh0Ry5rr3MNXhb17310EOPYP+oRlLXh3PMW1EFIl7qTlz+frhBr2epFYxctmV9tcDgg1sh5wLDTkXNNMnVKVIahzcQXUp9fHEI3u+BKwxEEeNRoqcMDAQOcbwB+dfCH1TiuXg6o4DyoQJVmPXv9IqbEad9s2F9pWBO9zAbjeJVPoNc3MvMC2iL1WkW3kz/JfFtSMb+yI1rrXx2CaO+aguJKfGHqDF7/vUVXUzOwA7XSQ/z703vDphX12QMOyLZY1f39hyV0XnH9+9rAD++1dwKnj6YpsS1rhbq86vrtBm9wPcI0FzJoyuSngWjwPy2p/r56NBziw3/41jsYDo2JwhV8dXwdY1oJngDucdBG5NBJJuw4YDjViZroPjys8qtxS6kJlyXxAQ9PwasCVExTl7kgk5fw9DhmiPekuhd96FO1WMUreFyrpgHvuOXvIRqKA859vEpX7Pg5OiPakuxDuxb26PGhjRPO/nj/KZoQsK/ykIJd6FLWIyp9iZmZFAHtripiZ7kPYArjeHAi6yrLany4no+ILC5Ge1M9E5Gqf4nU2ky6wrLMOVCpvIuju3to8ZXLTTSKeHYMqa5IbOyq6KhfoxkbUTN8GrPIpfsbGvsiyFvhldWuCSCQ9V5Q7cY/2eQi3JZIdno7xZg+I/CVE9buOqsAAhr02kVjwfFDZpWCaqVMMkasLixyfq7KV9/wYqrqzEzMzKxW9FfBLl9kK94vqXVNnTNve3982Uo2elSt3Ne7d++6iwsZmCf5j1kFBV8WtzsDH+BO4Lp8+DZsEcEIZ1rcQGRS1s2qEHh8aOvCi30qyu3trc2vrpBPFzs0uJDO6gM+Wkb+7MNqXHfC8MKFbW0uWPDzlsKbha0S4hMofOuSAVyV/dj82RbVofu/+OSp/eDGCcKutxppyU10p1OTaWuFO4S/I91jdocg2MeRHiUT7sxOVVdN7e6aZPt2AK4FzqDwiKsUosFls4/r4pvZdtRJal4uLppk9KiS6vHAnp43qX5DlQJ8A4kYDca/9/ERR94eTS5dmpzU36DxEzwDGHk4eTf7h5Jh+Jf9w8jXyZxO7BXk0R26nM4f3iUJf3/bJh/rp7Kf4f8f/AAccnB+iEhzvAAAAAElFTkSuQmCC">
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
                <img alt="" width="32" height="32" src="data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAEAAAABACAYAAACqaXHeAAAABmJLR0QA/wD/AP+gvaeTAAADkklEQVR4nO2ZP2gTURzHPy9JzdWuOmj3dnARBBcHq2MdJeIYHGrHCopDKxw2ETuJoy3OKkERpOAkcbQK4iIKdm0LInSwSWNinkP+35/cn9zLPep9trx7737vvt+77717gYSEhISEhIT/FTGOIsa9azeQ8qoU8mst3Shivt4fR10/ZFQXaF/8UwAhxbxRnzhzCPOq6/pF7R1wKzdpTLENnOpvTmXS0xXz+Y7S2j5JqTx5dooFLBcPIOvNiyrrBkGdAGbeEHDH6ZAUHH0BJuu/F4Fp56NyTlXdoKjJADNvGI2DH7gKoE8OKLkDhrvfQpcciF4AM29IIW57ddMlByIXINs4uInd/V+2jkJeirp2GKIVwCX5JawC3y2NM8fN66cjrR+CSAVwefb3agesgyhb++uQA9EJ4PLsS3jIo1JVSN7bjmmQA5EJMNx9ELJRto+Kfz0QjQAe7gNUHrzaxZoDMBt3DkQigJf7PfTLgdEF8OF+Bx1zYGQB/LuvZw6MJkAA90HPHBhJgCDu99ArB8ILEND9DrrlgG1PcHI5d16mOOs5sn5wDmFzf3e4+60ckCJtbQz+XWDmjk3WuSJTnPQ7JEXqc2X1xceB0v0/jJXcMlAIPJk2EpZqhdJjr37GSu4bMDswuSD7A2bumNHgHXAhxDRXDgulYrdu76RzGWA5xAk7eLrfY7QcyNbFIuEuHmC5fa1AhEthCWvDnv1+HHPA7+vQzBtCyLvBZjdYnp2Z7p3fdweUG0DRaYQPtmqZqSe+Z+C0Hkgx52dstl5ZAMK/NqUssr5e787Fetx3CHZO0ORndYJNzNKfIPMIlQOtvcZtbALIDYT45DlXml+qqy8/9LfZ3gLVYmkL2PI62eiIMsgBAdo58MxtRHu3yer+3mGmtoT5phJmFkr/GBlG4PWAy26TkHIt7MVDrAIE+y5w2Wvcq07UfL55nIlNgEDfBYrchxgFaOFvPaDKfYhZAF85oNB9iF0A7xxQ6T7ELIBnDih2H2LPABiWA6rdBw0EcM2BMbgPWgjgnAPjcB80EMAtBwSsWPtG7T5oIEALew4AJyy/I3cfNBHAKQfsfaJ3H7QRwCkHBlDiPmgigEsOdFHlPmgiQAvHHACF7oNGAgjRLDu2K3QfdBLgb9MpCHerFeF7rzEM2gjQzoG3/W1SiPt+d5rDkvbuMj4al2c20zKVEYh9YK1WKG3EPaeEhISEhISEo8s/LBm5yfFNvuQAAAAASUVORK5CYII=">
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
        "ORCA Network Health Monitor | "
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


# Readable reference guides for the advanced metrics.
def show_general_guide(session_key, guide):
    rows = {
        "data_retransmission_rate": [
            ("Below 1%", "Good", "#16835d"),
            ("1–5%", "Possible delivery problems", "#a65d00"),
            ("Above 5%", "Significant delivery problems", "#c03939"),
        ],
        "avg_rtt_ms": [
            ("Below 20 ms", "Excellent", "#16835d"),
            ("20 to under 50 ms", "Good", "#16835d"),
            ("50–100 ms", "Fair", "#a65d00"),
            ("Above 100 ms", "Slow", "#c03939"),
        ],
        "avg_throughput_mbps": [
            ("Web browsing", "1–5 Mbps", None),
            ("Video calls", "1–5 Mbps", None),
            ("HD streaming", "3–10 Mbps", None),
            ("4K streaming", "15–25+ Mbps", None),
        ],
        "avg_interarrival_ms": [
            ("Shorter gaps", "Common during active internet usage", None),
            ("Longer gaps", "Common during light usage or idle periods", None),
        ],
    }
    with st.container(border=True):
        st.markdown("**General guide**")
        if session_key == "avg_throughput_mbps":
            st.caption("Approximate bandwidth needs by activity")
        if session_key not in rows:
            st.write(guide)
            return
        for left, right, color in rows[session_key]:
            dot = (f'<span aria-hidden="true" style="color:{color};margin-right:8px">●</span>'
                   if color else "")
            right_style = f"color:{color};" if color else ""
            st.html(
                '<div style="display:flex;flex-wrap:wrap;align-items:baseline;'
                'justify-content:space-between;gap:6px 20px;padding:9px 0;'
                'border-bottom:1px solid rgba(128,128,128,.18);font-size:0.95rem">'
                f'<span>{dot}<strong>{html.escape(left)}</strong></span>'
                f'<span style="{right_style}">{html.escape(right)}</span></div>'
            )
        if session_key == "avg_throughput_mbps":
            st.info("Measured throughput shows how much data is moving, not your maximum internet speed.")
        elif session_key == "avg_interarrival_ms":
            st.info("There is no single normal number. Longer gaps do not necessarily indicate a connection problem.")
        else:
            st.caption("These are approximate reference ranges, not a diagnosis by themselves.")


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

        show_general_guide(session_key, guide)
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
    st.subheader("Check your actual internet connection")
    st.write(
        "Download ORCA to monitor your network in real time "
        "and receive personalized troubleshooting recommendations."
    )
    st.caption(
        "The hosted website cannot access network packets "
        "or Wireshark on your computer."
    )

    # Serve the ZIP from the application folder when available.
    package_name = "ORCA-NetworkHealthMonitor.zip"
    package_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), package_name)
    if os.path.isfile(package_path):
        with open(package_path, "rb") as package:
            st.download_button(
                "Download ORCA for Windows",
                data=package.read(),
                file_name=package_name,
                mime="application/zip",
                type="primary",
                use_container_width=True,
            )
    else:
        st.info("The download package is not available in this copy of ORCA. Use the online website to download it.")

    st.caption("ZIP package · Windows 10/11 · Version 1.0")
    st.info(
        "Using a MacBook or another operating system? "
        "Live Monitoring is currently available for Windows only. "
        "You can still explore all four simulated network conditions "
        "using Demo Mode in your browser."
    )
    st.divider()
    st.subheader("Get started in three easy steps")
    st.markdown("""
1. **Download:** Save the ORCA ZIP package to your computer.
2. **Extract:** Right-click the ZIP file and select Extract All.
3. **Launch:** Open the extracted folder and double-click `ORCA.bat`.
""")
    st.info(
        "First-time setup: ORCA automatically prepares its Python environment "
        "and installs the required packages. If Python or Wireshark is missing, "
        "the launcher will guide you. Keep the Command Prompt window open while using ORCA."
    )
    with st.expander("System requirements"):
        st.markdown("""
- Windows 10 or 11 (tested on Windows 11)
- [Python 3.13](https://www.python.org/downloads/) — select Add Python to PATH
- [Wireshark](https://www.wireshark.org/download.html) with TShark and Npcap
- Internet access for package installation

After installing missing prerequisites, double-click `ORCA.bat` again.
""")
    st.divider()
    st.button(
        "Explore Demo Instead",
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
