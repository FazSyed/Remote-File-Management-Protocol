import socket # for network communication (TCP/IP)
import base64 # encoding/decoding data to base64 format
from Crypto.PublicKey import RSA # RSA key pair generation and handling asymmetric encryption
from Crypto.Cipher import PKCS1_OAEP, AES # aencryption/decryption ciphers
from Crypto.Random import get_random_bytes # for generating secure random bytes
from Crypto.Util.Padding import pad, unpad # handle data padding for AES encryption

class RFMPClient:
    '''
    RFMP Client class to handle connection, setup, and operations with the server.
    '''
    def __init__(self, server_ip='127.0.0.1', server_port=9999):
        '''Initialize client with server IP and port'''
        # save server ip and port
        self.server_ip = server_ip
        self.server_port = server_port
        # creation of tcp socket 
        self.client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        
        # variables for encryption settings
        self.encryption_enabled = False # whether encryption is enabled
        self.encryption_method = None # 'AES' or 'Caesar'
        self.session_key = None # session key for encryption
        self.server_public_key = None # server's RSA public key
        
        # generate RSA keys pairs for client
        self.rsa_key = RSA.generate(2048) # 2048-bit RSA key
        self.private_key = self.rsa_key  # client's private key
        self.public_key = self.rsa_key.publickey().export_key() # client's public key
    
    def aes_encrypt(self, data):
        '''Encrypt data using AES'''
        # create new AES cipher with out session key (CBC mode)
        cipher = AES.new(self.session_key, AES.MODE_CBC)
        iv = cipher.iv # initialization vector
        # Initialization vector is a random value used to ensure that the same plaintext encrypts to different ciphertexts each time.
        # pad text and encrypt it 
        encrypted_data = cipher.encrypt(pad(data.encode(), AES.block_size))
        # send iv + ciphertext together, base64 encoded
        return base64.b64encode(iv + encrypted_data).decode()
    
    def aes_decrypt(self, encrypted_data):
        '''Decrypt data using AES'''
        # decode from base 64
        raw_data = base64.b64decode(encrypted_data)
        iv = raw_data[:AES.block_size] # extract the initialization vector from the beginning of the encrypted data
        # create cipher with same key and iv
        cipher = AES.new(self.session_key, AES.MODE_CBC, iv)
        # decrypt and unpad
        decrypted_data = unpad(cipher.decrypt(raw_data[AES.block_size:]), AES.block_size)
        # return decrypted data as string
        return decrypted_data.decode()
    
    def caesar_encrypt(self, data, shift):
        '''Encrypt data using Caesar cipher'''
        result = "" # store encrypted result as string
        # shift only letters, keep others as they are 
        for char in data:
            if char.isalpha():
                shift_base = 65 if char.isupper() else 97
                # shift character and wrap around alphabet
                result += chr((ord(char) - shift_base + shift) % 26 + shift_base)
            else:
                # keep non-letters as they are
                result += char
        return result

    def caesar_decrypt(self, encrypted_data, shift):
        '''Decrypt data using Caesar cipher'''
        # decrypt by shifting in the opposite direction
        return self.caesar_encrypt(encrypted_data, -shift)
    
    def send_packet(self, packet_type, *fields):
        '''Send packet to server'''
        # build packet
        packet = f"{packet_type},{','.join(str(f) for f in fields)}"
        # send to server
        self.client_socket.sendall(packet.encode()) # # sendall -- to ensure all data is sent
        print(f"[SENT] {packet_type} packet")
    
    def receive_packet(self):
        '''Receive packet from server'''
        try:
            # read up to 4096 bytes from server
            data = self.client_socket.recv(4096).decode()
            if data:
                 # split by comma to get fields
                return data.split(',')
            return None
        except Exception as e:
            print(f"[ERROR] Receiving packet: {e}")
            return None
    
    def connect(self):
        '''Connect to the server'''
        try:
             # try to connect to server socket
            self.client_socket.connect((self.server_ip, self.server_port))
            print(f"[CONNECTED] Connected to server at {self.server_ip}:{self.server_port}")
            return True
        except Exception as e:
            print(f"[ERROR] Connection failed: {e}")
            return False
    
    def setup_phase(self):
        '''Handle setup phase including encryption negotiation'''
        
        print("\n===== SETUP PHASE =====")
        
        # Ask user about encryption
        print("\nEnable Encryption?")
        print("1. Yes")
        print("0. No")
        
        choice = input("Enter choice (1 or 0): ").strip()
        
        if choice == '1':
            self.encryption_enabled = True
            secure_flag = '1'
        else:
            self.encryption_enabled = False
            secure_flag = '0'

        # send start-packet with start packet, protocol name, version and secure flag
        
        # Send start-packet
        self.send_packet('SS', 'RFMP', 'v1.0', secure_flag)
        
        # Receive confirm-connection-packet
        response = self.receive_packet()
        if not response or response[0] != 'CC':
            print("[ERROR] Failed to receive valid confirmation packet")
            return False
        
        print("[SETUP] Connection confirmed by server")
        
        # Handle encryption setup if enabled
        if self.encryption_enabled:
            # receive server's public key
            server_public_key_pem = response[1]
            # import server's public key for encryption 
            self.server_public_key = RSA.import_key(server_public_key_pem)
            print("[SETUP] Received server's public key")
            
            # ask user to choose encryption method
            print("\nChoose encryption method:")
            print("1. AES")
            print("2. Caesar Cipher")
            
            enc_choice = input("Enter choice (1 or 2): ").strip()
            
            if enc_choice == '1':
                self.encryption_method = 'AES'
                # generate random 16-byte session key for AES-128
                self.session_key = get_random_bytes(16)  # 16 bytes for AES-128
                
                # encrypt session key with server's public key
                cipher_rsa = PKCS1_OAEP.new(self.server_public_key) # create RSA cipher object
                encrypted_key = cipher_rsa.encrypt(self.session_key) # encrypt session key with RSA public key
                encrypted_key_b64 = base64.b64encode(encrypted_key).decode() # encode to base64 for transmission
                
                # send Encryption-Packet with method, encrypted key and our public key
                self.send_packet('EC', 'AES', encrypted_key_b64, self.public_key.decode())
                print("[SETUP] AES encryption configured")
            
            elif enc_choice == '2':
                # use Caesar cipher
                self.encryption_method = 'Caesar'
                # get shift value from user
                shift = input("Enter Caesar cipher shift value (e.g., 3): ").strip()
                self.session_key = int(shift) # store shift value as session key
                
                # encrypt shift value with server's public key
                cipher_rsa = PKCS1_OAEP.new(self.server_public_key) # create RSA cipher object using server's public key
                encrypted_shift = cipher_rsa.encrypt(str(self.session_key).encode()) # encrypt shift value with RSA public key
                encrypted_shift_b64 = base64.b64encode(encrypted_shift).decode() # encode to base64 for transmission
                
                # send encryption-packet
                self.send_packet('EC', 'Caesar', encrypted_shift_b64, self.public_key.decode())
                print(f"[SETUP] Caesar cipher encryption configured with shift {self.session_key}")
            
            else:
                # user entered invalid choice
                print("[ERROR] Invalid encryption choice")
                return False
        
        print("\n[SETUP] Setup phase complete!")
        return True
    
    def operation_phase(self):
        '''Operation phase to handle user commands'''
        print("\n===== OPERATION PHASE =====")
        
        while True:
            # print simple menu every loop
            print("\n" + "="*50)
            print("RFMP Client - Remote File Management")
            print("="*50)
            print("\nAvailable Commands:")
            print("  0.  Exit                - Close connection")
            print("  1.  mkdir <dirname>     - Create directory")
            print("  2.  cd <path>           - Change directory")
            print("  3.  rmdir <dirname>     - Remove directory")
            print("  4.  del <filename>      - Delete file")
            print("  5.  ren <old> <new>     - Rename file/folder")
            print("  6.  ls [path]           - List directory contents")
            print("  7.  pwd                 - Print working directory")
            print("  8.  whoami              - Get current user")
            print("  9.  hostname            - Get system hostname")
            print("  10. date                - Get current date")
            print("  11. openRead <file>     - Read file from server")
            print("  12. openWrite <file>    - Write file to server")
            print("="*50)
            
            # user can enter number or full command
            choice = input("\nEnter command number or full command: ").strip()
            
            if choice == '0' or choice.lower() == 'exit':
                # closing phase: tell server we are disconnecting
                self.send_packet('End', 'Client disconnecting')
                
                # wait for server confirmation
                response = self.receive_packet()
                if response and response[0] == 'SC':
                    print(f"\n[SERVER] {response[1]}")
                
                print("[CLOSING] Connection closed")
                break
            
             # mapping number choices to command names
            command_map = {
                '1': 'mkdir', 
                '2': 'cd',
                '3': 'rmdir', 
                '4': 'del', 
                '5': 'ren',
                '6': 'ls', 
                '7': 'pwd', 
                '8': 'whoami', 
                '9': 'hostname', 
                '10': 'date',
                '11': 'openRead', 
                '12': 'openWrite'
            }
            
            # if user entered a number, get the real command
            if choice in command_map:
                cmd = command_map[choice] # get command name from number choice
                
                # get arguments for commands that need them
                if cmd in ['mkdir', 'cd', 'rmdir', 'del', 'openRead', 'openWrite']:
                    arg = input(f"Enter argument for {cmd}: ").strip()
                    full_command = f"{cmd} {arg}" # build full command string
                elif cmd == 'ren':
                    old_name = input("Enter current name: ").strip() # get old name
                    new_name = input("Enter new name: ").strip() # get new name
                    full_command = f"{cmd} {old_name} {new_name}" # build full command string
                elif cmd == 'ls':
                    path = input("Enter path (or press Enter for current): ").strip()
                    full_command = f"{cmd} {path}" if path else cmd
                else:
                    # commands with no extra args
                    full_command = cmd
            else:
                # User entered full command manually
                full_command = choice
            
            # split command into parts
            cmd_parts = full_command.split()
            cmd = cmd_parts[0].lower()

            # special handling for openRead
            if cmd == 'openread':
                if len(cmd_parts) < 2:
                    print("[ERROR] Please specify filename")
                    continue
                
                filename = cmd_parts[1]
                # send command to server
                self.send_packet('CM', 'openRead', filename)
                
                # Receive response
                response = self.receive_packet()
                if response:
                    if response[0] == 'SC': # success packet from server
                        content = response[1] # file content from server
                        
                        # Decrypt if encryption is enabled
                        if self.encryption_enabled:
                            if self.encryption_method == 'AES':
                                content = self.aes_decrypt(content)
                            else:  # Caesar
                                content = self.caesar_decrypt(content, self.session_key)
                        
                        print("\n[FILE CONTENT]")
                        print("-" * 50)
                        print(content)
                        print("-" * 50)
                    
                    elif response[0] == 'EE':
                        error_code = response[1] # error code from server
                        error_msg = response[2] # error message from server
                        print(f"[ERROR {error_code}] {error_msg}")
            
            # special handling for openWrite
            elif cmd == 'openwrite':
                # check if filename is provided using length of cmd_parts
                if len(cmd_parts) < 2:
                    print("[ERROR] Please specify filename")
                    continue
                
                filename = cmd_parts[1] # filename to write to on server
                # tell server we want to write this file
                self.send_packet('CM', 'openWrite', filename)
                
                # wait for reply
                response = self.receive_packet()
                if response:
                    if response[0] == 'SC':
                        print(f"[SUCCESS] {response[1]}")
                        
                        # get text from user to write into file
                        print("\nEnter content to write to the file.")
                        print("Press Enter when done:")
                        content = input()
                        
                        # Encrypt if encryption is enabled
                        if self.encryption_enabled:
                            if self.encryption_method == 'AES':
                                encrypted_content = self.aes_encrypt(content)
                            else:  # Caesar
                                encrypted_content = self.caesar_encrypt(content, self.session_key)
                        else:
                            encrypted_content = content
                        
                        # Send Data Packet
                        self.send_packet('DP', encrypted_content)
                        
                        # Receive final response
                        final_response = self.receive_packet()
                        if final_response:
                            if final_response[0] == 'SC':
                                print(f"[SUCCESS] {final_response[1]}")
                            elif final_response[0] == 'EE':
                                print(f"[ERROR {final_response[1]}] {final_response[2]}")
                    
                    elif response[0] == 'EE':
                        error_code = response[1] # error code from server
                        error_msg = response[2] # error message from server
                        print(f"[ERROR {error_code}] {error_msg}")
            
            # all other commands go here (mkdir, cd, ls, etc.)
            else:
                self.send_packet('CM', 'prompt', full_command)
                
                # Receive response
                response = self.receive_packet()
                if response:
                    if response[0] == 'SC':
                        result = response[1]
                        
                        # Decrypt if encryption is enabled
                        if self.encryption_enabled:
                            if self.encryption_method == 'AES':
                                result = self.aes_decrypt(result)
                            else:  # Caesar
                                result = self.caesar_decrypt(result, self.session_key)
                        
                        print(f"\n[SUCCESS]\n{result}")
                    elif response[0] == 'EE':
                        error_code = response[1] # error code from server
                        error_msg = response[2] # error message from server
                        print(f"[ERROR {error_code}] {error_msg}")
    
    def run(self):
        '''Run the RFMP client'''
        # first connect to server
        if not self.connect():
            return
        
        # then run setup (encryption, etc.)
        if not self.setup_phase():
            print("[ERROR] Setup failed")
            return
        
        # then go into main loop
        self.operation_phase()
        
        # Close connection
        self.client_socket.close()
        print("[DISCONNECTED] Goodbye!")

if __name__ == "__main__":
    # create client object and start it
    client = RFMPClient('127.0.0.1', 9999)
    client.run()