import socket
import requests

ip_path = r"targets.txt"
host = open(ip_path, 'r').read()

port_path = r"ports.txt"
ports = open(port_path, 'r').readlines()

def port_check(host, ports):
    open_ports = 0
    closed_ports = 0
    unknown_ports = 0

    if host != "127.0.0.1":
        print("\nInvalid host! Only approved local targets are permitted!\n")
        return
    
    with open("LNEC_Report.txt", "a") as file:
        file.write(f"\n~~~~~ Port Check Results for Host:{host} ~~~~~\n")

    for port in ports:
        port_num = int(port.strip()) #<- converts port to int + removes whitespace
    #^ put before "try:" so that it'll iterate + print each port 
    
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as connection:
                connection.settimeout(0.3)
                port_status = connection.connect_ex((host.strip(), port_num))

            if port_status == 0:
                status = "OPEN"
                #print(f"Port {port_num}: OPEN\n")
                #with open("LNEC_Report.txt", "a") as file:
                    #file.write(f"\n{port_num} is OPEN.\n")
                open_ports += 1
            else:
                status = "CLOSED"
                #print(f"Port {port_num}: CLOSED\n")
                #with open("LNEC_Report.txt", "a") as file:
                    #file.write(f"\n{port_num} is CLOSED.\n")
                closed_ports += 1
       
        except OSError: #<- connection error, record as unknown
            status = "UNKNOWN - ADDING TO SEPERATE LIST"
            unknown_ports += 1

        except socket.error: #<- socket connection error
            print(f"Error: {socket.error}!")

        result = f"Port {port_num}: {status}" #<- will print every port + its independent status
        print(result)
        with open("LNEC_Report.txt", "a") as file:
            file.write(result + "\n")
    
    with open("LNEC_Report.txt", "a") as file:
        file.write(f"Total ports checked: {len(ports)}\n")
        file.write(f"Open Ports: {open_ports}\n")
        file.write(f"Closed Ports: {closed_ports}\n")
        file.write(f"Ports of unknown status: {unknown_ports}\n")

    if open_ports == 0:
        with open("LNEC_Report.txt", "a") as file:
            file.write(f"\n{open_ports} open ports found - minimal security risk, but genuine users can't access!\n")
    elif open_ports >= 1:
        with open("LNEC_Report.txt", "a") as file:
            file.write(f"\n{open_ports} open ports found - minimal security risk!\n")
    elif open_ports <= 3:
        with open("LNEC_Report.txt", "a") as file:
            file.write(f"\n{open_ports} open ports found - moderate security risk!!\n")
    elif open_ports <= 5:
        with open("LNEC_Report.txt", "a") as file:
            file.write(f"\n{open_ports} open ports found - high security risk!!!\n")
    else:
        with open("LNEC_Report.txt", "a") as file:
            file.write(f"\n{open_ports} open ports found - critical security risk!!!!!\n")

def banner_request(host, ports):
    if host != "127.0.0.1":
        print("\nInvalid host! Only approved local targets are permitted!\n")
        return
    
    with open("LNEC_Report.txt", "a") as file:
        file.write(f"\n~~~~~ Banner Request Results ~~~~~\n")
    with open("ports.txt", "r") as file:
        ports = [int(line.strip()) for line in file] #<- reads each port and converts to int 

    second_port = ports[1] #<- specifically takes 2nd port from file (19090)
    third_port = ports[2] #<- specifically takes 3rd port from file (20001)

    try:
        s = socket.socket()
        s.settimeout(5)
        s.connect((host.strip(), second_port))
        banner1 = s.recv(1024).decode().strip() #<- .decode() to convert to string + .strip() to remove whitespace
        print(f"\nBanner for {host}:{second_port} -> {banner1}!\n")
        s.close() #<- close socket after checking 2nd port
        
        s = socket.socket() #<- re-open socket to check 3rd port
        s.settimeout(5)
        s.connect((host.strip(), third_port))
        banner2 = s.recv(1024).decode().strip() 
        print(f"\nBanner for {host}:{third_port} -> {banner2}!\n")
        s.close() #<- close socket again

        with open("LNEC_Report.txt", "a") as file:
            file.write(f"\nBanner for {host}:{second_port} -> {banner1}!\n")
            file.write(f"\nBanner for {host}:{third_port} -> {banner2}!\n")

    except OSError as error:
        print(f"Error: {error}!")

    except socket.error: 
        print(f"Error: {socket.error}!")

def http_request(host):
    if host != "127.0.0.1":
        print("\nInvalid host! Only approved local targets are permitted!\n")
        return

    http_get = requests.get(f'http://{host}:18080/')
    print(f"\nHTTP Get: {http_get}")
    with open("LNEC_Report.txt", "a") as file:
        file.write(f"\n~~~~~ HTTP Request Results ~~~~~\n")
        file.write(f"\nHTTP Get: {http_get}\n")
        file.write(f"\n{http_get.content}\n")
        if http_get.status_code == 200: #<- needs .status_code, otherwise will always return false
            print("\nHTTP GET Successful! Updating report ^^\n")
        else:
            print("\nHTTP GET Failed :( Updating report\n")

    http_post = requests.post(f'http://{host}:18080//// / post', data ={'key':'value'})
    print(f"\nHTTP Post: {http_post}")
    with open("LNEC_Report.txt", "a") as file:
        file.write(f"\nHTTP Post: {http_post}\n")
        file.write(f"\n{http_post.content}\n")
        if http_post.status_code == 200:
            print("\nHTTP POST Successful! Updating report ^^\n")
        else:
            print("\nHTTP POST Failed :( Updating report\n")

    http_put = requests.post(f'http://{host}:18080//// / put', data ={'key':'value'})
    print(f"\nHTTP Put: {http_put}")
    with open("LNEC_Report.txt", "a") as file:
        file.write(f"\nHTTP Put: {http_put}\n")
        file.write(f"\n{http_put.content}\n")
        if http_put.status_code == 200:
            print("\nHTTP PUT Successful! Updating report ^^\n")
        else:
            print("\nHTTP PUT Failed :( Updating report\n")

def main():
    file = open("LNEC_Report.txt", "a")
    
    while True:
        print("\nWelcome to the Local-Network Exposure Checker! L-NEC for short ( ^.^)/\n")
        print("Please select a service: \n1. L-NEC Port Status Check\n2. Banner Request \n3. HTTP Request \n4. Exit")
        operation = int(input("\nSelect Service: "))
        if operation == 1:
            port_check(host, ports)
            print("All check results have been summarised into 'LNEC_Report.txt'! Please check it out!\n")

        elif operation == 2:
            banner_request(host, ports)
            print("Banner request information has been written to L-NEC Report! Please check it out!\n")

        elif operation == 3:
            http_request(host)
            print("HTTP request information has been written to L-NEC Report! Please check it out!\n")

        elif operation == 4:
            print("Exiting program...")
            print("Bye bye!! (/ ^-^)/")
            exit()
        else:
            print("Sorry! That input is not recognised.\n please try again!\n")
            continue

if __name__ == "__main__":
    main()
