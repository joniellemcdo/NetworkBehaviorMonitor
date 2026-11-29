
import subprocess
import re

# TShark Configuration
TSHARK_PATH = r"C:\Program Files\Wireshark\tshark.exe"


# Network Interface Detection

def get_network_interfaces():
    """Retrieve available network interfaces from TShark."""

    result = subprocess.run(
        [TSHARK_PATH, "-D"],
        capture_output=True,
        text=True,
        check=True
    )

    return result.stdout


def identify_connection_type(name):
    """Identify the connection type from the adapter name."""

    name = name.lower()

    if any(word in name for word in ["wi-fi", "wifi", "wireless", "wlan"]):
        return "Wi-Fi"

    if "bluetooth" in name:
        return "Bluetooth"

    if "loopback" in name:
        return "Loopback"

    if "ethernet" in name:
        return "Ethernet"

    return "Other"


def get_available_adapters():
    """Extract network adapter information from TShark."""

    raw_interfaces = get_network_interfaces()
    adapters = []

    for line in raw_interfaces.splitlines():

        # Extract the interface number, device identifier, and name.
        match = re.match(
            r"^\s*(\d+)\.\s+(\S+)(?:\s+\((.*)\))?\s*$",
            line
        )

        if not match:
            continue

        number = int(match.group(1))
        device_id = match.group(2)
        name = match.group(3) or device_id

        connection_type = identify_connection_type(name)

        adapters.append({
            "number": number,
            "device_id": device_id,
            "name": name,
            "connection_type": connection_type
        })

    return adapters


def get_supported_adapters():
    """Return Wi-Fi and Ethernet adapters for the application."""

    adapters = get_available_adapters()

    return [
        adapter for adapter in adapters
        if adapter["connection_type"] in ["Wi-Fi", "Ethernet"]
    ]


def find_adapter(connection_type):
    """Find an adapter matching the requested connection type."""

    adapters = get_supported_adapters()

    for adapter in adapters:

        if adapter["connection_type"].lower() == connection_type.lower():
            return adapter

    return None


# Packet Capture

def capture_packets(interface=None, duration=10):
    """Capture network traffic and return packet data in CSV format."""

    if duration <= 0:
        raise ValueError("Capture duration must be greater than zero.")

    # Use the detected Wi-Fi adapter when no interface is specified.
    if interface is None:

        adapter = find_adapter("Wi-Fi")

        if adapter is None:
            adapter = find_adapter("Ethernet")

        if adapter is None:
            raise RuntimeError(
                "No supported Wi-Fi or Ethernet adapter was found."
            )

        interface = adapter["device_id"]

    command = [
        TSHARK_PATH,
        "-i", str(interface),
        "-a", f"duration:{duration}",
        "-T", "fields",
        "-E", "header=y",
        "-E", "separator=,",
        "-E", "occurrence=f",

        # General packet information
        "-e", "frame.number",
        "-e", "frame.time_relative",
        "-e", "frame.time_delta",
        "-e", "frame.len",

        # TCP connection and payload information
        "-e", "tcp.stream",
        "-e", "tcp.len",

        # TCP delivery and retransmission indicators
        "-e", "tcp.analysis.retransmission",
        "-e", "tcp.analysis.fast_retransmission",
        "-e", "tcp.analysis.spurious_retransmission",
        "-e", "tcp.analysis.duplicate_ack",
        "-e", "tcp.analysis.out_of_order",

        # TCP acknowledgment response time
        "-e", "tcp.analysis.ack_rtt"
    ]

    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        check=True
    )

    return result.stdout


# Standalone Interface Detection and Capture Test

if __name__ == "__main__":

    print("Detecting network interfaces...", flush=True)

    adapters = get_available_adapters()

    print("\nAvailable Network Interfaces")

    for adapter in adapters:

        print(f"\nInterface Number: {adapter['number']}")
        print(f"Adapter Name: {adapter['name']}")
        print(f"Connection Type: {adapter['connection_type']}")
        print(f"Device ID: {adapter['device_id']}")

    # Display adapters supported by the application.
    supported_adapters = get_supported_adapters()

    print("\nSupported Network Adapters")

    for adapter in supported_adapters:

        print(
            f"{adapter['name']} "
            f"(Interface {adapter['number']})"
        )

    # Automatically locate the Wi-Fi adapter.
    selected_adapter = find_adapter("Wi-Fi")

    if selected_adapter is None:
        selected_adapter = find_adapter("Ethernet")

    if selected_adapter is None:

        print("\nNo supported network adapter was found.")

    else:

        print("\nSelected Network Adapter")
        print(f"Name: {selected_adapter['name']}")
        print(f"Interface Number: {selected_adapter['number']}")
        print(f"Device ID: {selected_adapter['device_id']}")

        duration = 5

        print(
            f"\nCapturing network traffic for {duration} seconds...",
            flush=True
        )

        raw_data = capture_packets(
            interface=selected_adapter["device_id"],
            duration=duration
        )

        # Exclude the CSV header when counting captured packets.
        packet_count = max(
            0, len(raw_data.splitlines()) - 1
        )

        print(f"\nTotal Packets Captured: {packet_count}")

        if packet_count > 0:

            print("Packet capture successful.")

            print("\nSample Packet Data")

            for line in raw_data.splitlines()[:6]:
                print(line)

        else:

            print("No packets were captured.")
            print("Verify that the selected adapter is connected.")

    print("\nNetwork interface test complete.")
