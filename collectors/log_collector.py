from database.database import insert_security_log
def read_logs():

    with open("collectors/sample_auth.log", "r") as file:

        for line in file:

            parts = line.strip().split(",")

            timestamp = parts[0]
            ip_address = parts[1]
            event_type = parts[2]
            insert_security_log(timestamp, ip_address, event_type)

            print("Timestamp:", timestamp)
            print("IP Address:", ip_address)
            print("Event:", event_type)
            print("----------------------")


if __name__ == "__main__":
    read_logs()