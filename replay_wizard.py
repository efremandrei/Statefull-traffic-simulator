import os
import sys
from replay_engine import ReplayEngine

def clear_screen():
    os.system('cls' if os.name == 'nt' else 'clear')

def get_input(prompt, default=None):
    if default:
        user_input = input(f"{prompt} [{default}]: ")
        return user_input if user_input else default
    return input(f"{prompt}: ")

def main():
    clear_screen()
    print("========================================")
    print("   Network Traffic Replay Wizard (CLI)  ")
    print("========================================")

    config = {}
    
    # 1. PCAP File
    while True:
        pcap = get_input("Path to PCAP file")
        if os.path.exists(pcap):
            config['pcap'] = pcap
            break
        print("File not found, try again.")

    # 2. Role
    while True:
        role = get_input("Select Role (1=Client, 2=Server)", "1")
        if role == "1":
            config['mode'] = "client"
            break
        elif role == "2":
            config['mode'] = "server"
            break
        print("Invalid selection.")

    # 3. Network Config
    config['local_ip'] = get_input("Enter LOCAL IP (This machine)")
    config['remote_ip'] = get_input("Enter REMOTE IP (Target machine)")
    
    iface = get_input("Interface (Leave empty for default)", "")
    if iface:
        config['interface'] = iface
    else:
        config['interface'] = None

    try:
        config['timeout'] = int(get_input("Timeout (seconds)", "5"))
    except ValueError:
        config['timeout'] = 5

    print("\n----------------------------------------")
    print("Configuration Ready. Starting Replay...")
    print("----------------------------------------")

    # Run Engine
    engine = ReplayEngine(config)
    try:
        engine.run()
    except KeyboardInterrupt:
        print("\n[!] Aborted by user.")
    except PermissionError:
        print("\n[!] Error: Please run as Administrator/Root.")
    except Exception as e:
        print(f"\n[!] Unexpected Error: {e}")

if __name__ == "__main__":
    main()