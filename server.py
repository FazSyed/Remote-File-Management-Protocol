import threading # for creating and managing multiple threads
import socket # for network communication (TCP/IP)
import os # file and directory operations
import subprocess # for executing system commands
import base64 # encoding/decoding data to base64 format
import platform # to detect the operating system (Windows, Linux, etc.)
from Crypto.PublicKey import RSA # RSA key pair generation and handling asymmetric encryption
from Crypto.Cipher import PKCS1_OAEP, AES # aencryption/decryption ciphers
from Crypto.Util.Padding import pad, unpad # handle data padding for AES encryption

class RFMPServer:
    '''
    RFMP Server implementation with encryption support and multi-threading
    '''
    def __init__(self, host='127.0.0.1', port=9999):
        '''Initialize server with host and port'''
        # save host and port
        self.host = host
        self.port = port
        # create TCP socket for the server
        self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        # bind server socket to host and port
        self.server_socket.bind((self.host, self.port))
        # start listening for clients (max 5 in queue)
        self.server_socket.listen(5)
        
        # generate RSA key pair for this server with 2048-bit encryption strength
        self.rsa_key = RSA.generate(2048)
        # Store the private key for decrypting messages from clients
        self.private_key = self.rsa_key
        # Extract and convert the public key to bytes for sending to clients
        self.public_key = self.rsa_key.publickey().export_key()
        
        # Display server startup information
        print(f"[SERVER] Listening on {self.host}:{self.port}")
        # Confirm that RSA key pair was created successfully
        print(f"[SERVER] Successfully generated RSA key pair")
    
    def aes_encrypt(self, data, session_key):
        '''Encrypt data using AES'''
        # create AES cipher with given session key (CBC mode)
        cipher = AES.new(session_key, AES.MODE_CBC)
        iv = cipher.iv  # get initialization vector which is needed for decryption. 
        # Initialization vector is a random value used to ensure that the same plaintext encrypts to different ciphertexts each time.
        encrypted_data = cipher.encrypt(pad(data.encode(), AES.block_size)) # pad the data and encrypt it
        # return iv + encrypted data as base64 string
        return base64.b64encode(iv + encrypted_data).decode()
    
    def aes_decrypt(self, encrypted_data, session_key):
        '''Decrypt data using AES'''
        # decode base64 string
        raw_data = base64.b64decode(encrypted_data)
        iv = raw_data[:AES.block_size] # extract the initialization vector from the beginning of the encrypted data
        # create cipher with same key and IV
        cipher = AES.new(session_key, AES.MODE_CBC, iv)
        # decrypt and remove padding
        decrypted_data = unpad(cipher.decrypt(raw_data[AES.block_size:]), AES.block_size)
        # return decrypted data as string
        return decrypted_data.decode()
    
    def caesar_encrypt(self, data, shift):
        '''Encrypt data using Caesar cipher'''
        result = "" # store encrypted result as string
        # shift only alphabet letters
        for char in data:
            if char.isalpha():
                shift_base = 65 if char.isupper() else 97
                result += chr((ord(char) - shift_base + shift) % 26 + shift_base)
            else:
                # keep non-letters as they are
                result += char
        return result # return encrypted string
    
    def caesar_decrypt(self, encrypted_data, shift):
        '''Decrypt data using Caesar cipher'''
        # decrypt by shifting in the opposite direction
        return self.caesar_encrypt(encrypted_data, -shift)
    
    def send_packet(self, client_socket, packet_type, *fields):
        '''Send packet to client'''
        # build packet as TYPE,field1,field2,...
        packet = f"{packet_type},{','.join(str(f) for f in fields)}"
        # send packet to the client
        client_socket.sendall(packet.encode()) # sendall -- to ensure all data is sent
        print(f"[SENT] {packet}")
    
    def receive_packet(self, client_socket):
        '''Receive packet from client'''
        try:
            # receive up to 4096 bytes from client
            data = client_socket.recv(4096).decode()
            if data:
                print(f"[RECEIVED] {data}")
                # split incoming data by comma into fields
                return data.split(',')
            return None
        except Exception as e:
            print(f"[ERROR] Receiving packet: {e}")
            return None
    
    def handle_client(self, client_socket, client_address):
        '''Handle individual client connection'''
        print(f"\n[NEW CONNECTION] {client_address} connected")
        
        # variables for this client session
        encryption_enabled = False # whether encryption is enabled
        encryption_method = None # 'AES' or 'Caesar'
        session_key = None # session key for encryption
        file_arg = None  # file used by openWrite command
        
        try:
            # ===== SETUP PHASE =====
            
            # Receive Start-Packet from client
            start_packet = self.receive_packet(client_socket)
            if not start_packet or start_packet[0] != 'SS':
                print("[ERROR] Invalid Start Packet")
                return
            
            protocol_name = start_packet[1] # protocol name from client
            protocol_version = start_packet[2] # protocol version from client
            secure_flag = start_packet[3] # '1' for encryption, '0' for no encryption
            
            # check protocol name and version
            if protocol_name != 'RFMP' or protocol_version != 'v1.0':
                print("[ERROR] Unsupported protocol or version")
                return
            
            # Send Confirm-Connection-Packet
            if secure_flag == '1':
                # client wants encryption
                encryption_enabled = True
                # send CC with server public key
                self.send_packet(client_socket, 'CC', self.public_key.decode())
                print("[SETUP] Encryption enabled, public key sent")
            else:
                # no encryption
                self.send_packet(client_socket, 'CC')
                print("[SETUP] No encryption chosen")
            
            # Receive Encryption-Packet (only if encryption is enabled)
            if encryption_enabled:
                # wait for encryption packet from client
                enc_packet = self.receive_packet(client_socket)
                if not enc_packet or enc_packet[0] != 'EC':
                    print("[ERROR] Invalid Encryption Packet")
                    return
                
                encryption_method = enc_packet[1] # 'AES' or 'Caesar'
                encrypted_session_key = base64.b64decode(enc_packet[2]) # encrypted session key (bytes)
                
                # create RSA cipher using server's private key. It is used to decrypt the session key sent by the client.
                cipher_rsa = PKCS1_OAEP.new(self.private_key)
                 
                if encryption_method == 'AES':
                    # AES uses random session key (bytes)
                    session_key = cipher_rsa.decrypt(encrypted_session_key)
                    print("[SETUP] AES session key decrypted")
                elif encryption_method == 'Caesar':
                    # Caesar shift stored as integer
                    session_key = int(cipher_rsa.decrypt(encrypted_session_key).decode())
                    print(f"[SETUP] Caesar shift key decrypted: {session_key}")
                else:
                    # unknown encryption method
                    self.send_packet(client_socket, 'EE', '104', 'Unsupported encryption method')
                    return
            
            print("[SETUP] Setup phase complete\n")
            
            # ===== OPERATION PHASE =====
            
            while True:
                # wait for next packet from this client
                packet = self.receive_packet(client_socket)
                
                if not packet:
                    # client closed connection
                    print(f"[CLOSING] Client {client_address} disconnected")
                    break
                
                packet_type = packet[0] # type of packet received from client
                
                # Handle End Packet - client wants to close
                if packet_type == 'End':
                    print(f"[CLOSING] Client {client_address} requested closure")
                    # send confirmation and break loop to close connection
                    self.send_packet(client_socket, 'SC', 'Connection closed successfully')
                    break
                
                # Handle Command Packet
                elif packet_type == 'CM':
                    command = packet[1] # command type from client
                    
                    # Handle openRead command (read file and send content)
                    if command == 'openRead':
                        filename = packet[2] # file name to read
                        try:
                            # open file and read all content
                            with open(filename, 'r') as f:
                                content = f.read()
                            
                            # encrypt file content if needed
                            if encryption_enabled:
                                if encryption_method == 'AES':
                                    encrypted_content = self.aes_encrypt(content, session_key) # encrypt content using AES
                                else:
                                    encrypted_content = self.caesar_encrypt(content, session_key) # encrypt content using Caesar
                                # send encrypted content
                                self.send_packet(client_socket, 'SC', encrypted_content)
                            else:
                                # send plain content
                                self.send_packet(client_socket, 'SC', content)
                            
                            print(f"[COMMAND] Read file: {filename}")
                        except FileNotFoundError:
                            self.send_packet(client_socket, 'EE', '200', f'File ({filename}) not found')
                        except Exception as e:
                            self.send_packet(client_socket, 'EE', '201', f'Error reading file')
                    
                    # Handle openWrite command (prepare for writing)
                    elif command == 'openWrite':
                        filename = packet[2]
                        # remember file name for next data packet
                        file_arg = filename
                        self.send_packet(client_socket, 'SC', f'Ready to write to {filename}')
                        print(f"[COMMAND] Opened file for writing: {filename}")
                    
                    # Handle general prompt commands (mkdir, cd, ls, etc.)
                    elif command == 'prompt':
                        prompt_command = packet[2] # command string from client
                        
                        try:
                            # split the command and arguments
                            cmd_parts = prompt_command.split()
                            cmd = cmd_parts[0].lower()
                            # initialize response message
                            response_msg = ""
                            
                            # mkdir - create directory
                            if cmd == 'mkdir':
                                dir_name = cmd_parts[1] # directory name to create
                                os.mkdir(dir_name)
                                response_msg = f'Directory created: {dir_name}'
                            
                            # cd - change directory
                            elif cmd == 'cd':
                                dir_path = cmd_parts[1] # directory path to change to
                                os.chdir(dir_path)
                                response_msg = f'Changed directory to: {os.getcwd()}'
                            
                            # rmdir or rd - remove directory
                            elif cmd in ['rmdir', 'rd']:
                                dir_name = cmd_parts[1] # directory name to remove
                                os.rmdir(dir_name)
                                response_msg = f'Directory removed: {dir_name}'
                            
                            # del - delete file
                            elif cmd == 'del':
                                file_name = cmd_parts[1] # file name to delete
                                os.remove(file_name)
                                response_msg = f'File deleted: {file_name}'
                            
                            # ren - rename file/folder
                            elif cmd == 'ren':
                                old_name = cmd_parts[1] # old name
                                new_name = cmd_parts[2] # new name
                                os.rename(old_name, new_name)
                                response_msg = f'Renamed {old_name} to {new_name}'
                            
                            # ls or dir - list directory contents
                            elif cmd in ['ls', 'dir']:
                                path = cmd_parts[1] if len(cmd_parts) > 1 else '.' # directory to list (default current)
                                contents = os.listdir(path)
                                response_msg = '\n'.join(contents)
                            
                            # pwd - print working directory
                            elif cmd == 'pwd':
                                cwd = os.getcwd() # get current working directory
                                response_msg = cwd
                            
                            # whoami - get current user name
                            elif cmd == 'whoami':
                                result = subprocess.run(['whoami'], capture_output=True, text=True)
                                response_msg = result.stdout.strip()
                            
                            # hostname - get machine hostname
                            elif cmd == 'hostname':
                                result = subprocess.run(['hostname'], capture_output=True, text=True)
                                response_msg = result.stdout.strip()
                            
                            # date - get current date (different on Windows and Linux/MacOS)
                            elif cmd == 'date':
                                if platform.system() == 'Windows':
                                    result = subprocess.run(['cmd', '/c', 'date', '/T'], capture_output=True, text=True)
                                else:  # Linux/macOS
                                    result = subprocess.run(['date', '+%m/%d/%Y'], capture_output=True, text=True)
                                response_msg = result.stdout.strip()
                            
                            else:
                                # unknown command from client
                                self.send_packet(client_socket, 'EE', '202', f'Unknown command: {cmd}')
                                print(f"[COMMAND] Executed: {prompt_command}")
                                continue
                            
                            # encrypt response if needed
                            if encryption_enabled:
                                if encryption_method == 'AES':
                                    # encrypt using AES
                                    encrypted_response = self.aes_encrypt(response_msg, session_key)
                                else:
                                    # encrypt using Caesar
                                    encrypted_response = self.caesar_encrypt(response_msg, session_key)
                                # send encrypted response to client
                                self.send_packet(client_socket, 'SC', encrypted_response)
                            else:
                                # send plain text response
                                self.send_packet(client_socket, 'SC', response_msg)
                            
                            print(f"[COMMAND] Executed: {prompt_command}")
                        
                        # Error handling for command execution with wrror packet, error codes, and error messages
                        except IndexError:
                            self.send_packet(client_socket, 'EE', '203', 'Missing command arguments')
                        except FileNotFoundError:
                            self.send_packet(client_socket, 'EE', '200', 'File or directory not found')
                        except PermissionError:
                            self.send_packet(client_socket, 'EE', '203', 'Permission denied')
                        except Exception as e:
                            self.send_packet(client_socket, 'EE', '203', 'Command execution error')

                # Handle Data Packet (used after openWrite)
                elif packet_type == 'DP':
                    # no file was opened for writing
                    if not file_arg:
                        self.send_packet(client_socket, 'EE', '203', 'No file opened for writing')
                        continue
                    
                    encrypted_content = packet[1] # content to write (possibly encrypted) from client
                    
                    # decrypt content if encryption is on
                    if encryption_enabled:
                        if encryption_method == 'AES':
                            content = self.aes_decrypt(encrypted_content, session_key)
                        else:  # Caesar
                            content = self.caesar_decrypt(encrypted_content, session_key)
                    else:
                        content = encrypted_content
                    
                    try:
                        # write content to the file
                        with open(file_arg, 'w') as f:
                            f.write(content)
                        # send success confirmation to client after writing to file
                        self.send_packet(client_socket, 'SC', f'Data written to {file_arg}')
                        print(f"[DATA] Wrote to file: {file_arg}")
                        # reset file_arg after writing
                        file_arg = None
                    except Exception as e:
                        self.send_packet(client_socket, 'EE', '201', 'Error writing file')
                
                else:
                    # unknown packet type from client
                    self.send_packet(client_socket, 'EE', '203', 'Unknown packet type')
        
        except Exception as e:
            print(f"[ERROR] Client {client_address}: {e}")
        
        finally:
            # always try to close client socket
            try:
                client_socket.close()
            except:
                pass
            print(f"[DISCONNECTED] {client_address}\n")
            # exit process (for safety in some cases)
            os._exit(0)
    
    def start(self):
        '''Start the server and accept connections'''
        print("[STARTED] Server is running...\n")
        
        try:
            while True:
                # wait for a new client connection
                client_socket, client_address = self.server_socket.accept()
                
                # create a new thread for each client
                client_thread = threading.Thread(
                    target=self.handle_client,
                    args=(client_socket, client_address),
                    daemon=True
                )
                client_thread.start()
                # print active threads (minus main thread)
                print(f"[ACTIVE CONNECTIONS] {threading.active_count() - 1}")
        
        except KeyboardInterrupt:
            # allow Ctrl+C to stop server
            print("\n[STOPPING] Server shutting down...")
        finally:
            # close server socket
            self.server_socket.close()
            print("[STOPPED] Server closed")

if __name__ == "__main__":
    # create server object and start it
    server = RFMPServer('127.0.0.1', 9999)
    server.start()
