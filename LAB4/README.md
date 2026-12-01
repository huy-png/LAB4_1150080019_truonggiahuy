# Lab 4 — Trao đổi khóa Diffie–Hellman và TCP Socket

Lab 4 thuộc học phần An toàn và bảo mật thông tin, hướng dẫn xây dựng ứng dụng Java để trao đổi khóa Diffie–Hellman giữa Alice và Bob, dẫn xuất khóa đối xứng và truyền thông điệp mã hóa qua TCP Socket. Giao diện dùng Java Swing và NetBeans GUI Builder, project được quản lý bằng Maven, lịch sử sự kiện được lưu trong SQL Server.

Tài liệu nguồn là [LAB4_HuongDan.docx](../LAB4_HuongDan.docx). README mô tả yêu cầu triển khai và tiêu chí kiểm thử theo tài liệu. Nội dung bài Nmap trước đây được lưu tại [README_Nmap.md](README_Nmap.md).

## Mục tiêu

- Tạo cặp khóa Diffie–Hellman 2048 bit, trao đổi khóa công khai và tính bí mật chung.
- So sánh fingerprint của hai bên để kiểm tra kết quả trao đổi khóa.
- Dẫn xuất khóa DES 8 byte và khóa AES 16 byte từ bí mật chung bằng SHA-256 theo mã mẫu.
- Mã hóa, giải mã văn bản UTF-8 và mở, lưu bản mã.
- Xây dựng TCP Server và Client ở dạng dòng lệnh và giao diện Swing.
- Ghi nhận và đối chiếu lịch sử thao tác bằng SQL Server.

## Môi trường và cấu hình project

| Thành phần | Cấu hình theo tài liệu |
| --- | --- |
| Java | Maven biên dịch với `maven.compiler.release=17`. |
| IDE | Apache NetBeans với Maven và Swing GUI Builder. |
| Project | `LAB4_DHSocket`, Group Id `vn.edu.lab`, phiên bản `1.0-SNAPSHOT`. |
| Package | `week_04`. |
| Lớp chạy chính | `week_04.frm_Menu`. |
| Vị trí project trong hướng dẫn | `C:\BaoMat\LAB4_DHSocket`. |
| Thư viện Maven | `com.microsoft.sqlserver:mssql-jdbc:12.8.1.jre11`. |
| Cơ sở dữ liệu | SQL Server Express và SSMS, cổng TCP `14333`. |
| Kết nối Socket | Mặc định `127.0.0.1:12345`. Có hướng dẫn chạy trên hai máy hoặc máy ảo. |

Diffie–Hellman, DES, AES và TCP Socket sử dụng các API có sẵn trong Java. Lần build đầu cần Internet để Maven tải dependency.

## Bài 4.1 — Alice, Bob và DESCS

Hai form `frm_Alice` và `frm_Bob` thực hiện trao đổi khóa qua thư mục `data_lab4` trong project. Alice tạo cặp khóa trước. Bob đọc khóa công khai của Alice và tạo cặp khóa dùng cùng tham số `p`, `g`. Mỗi bên đọc khóa công khai của bên kia, tính bí mật chung rồi dẫn xuất khóa DES.

| Tệp dữ liệu | Nội dung |
| --- | --- |
| `A.pub` | Khóa công khai của Alice, mã hóa Base64 từ biểu diễn X.509. |
| `B.pub` | Khóa công khai của Bob, cùng định dạng. |
| `A.txt` | Khóa DES do Alice dẫn xuất, dài 16 ký tự HEX. |
| `B.txt` | Khóa DES do Bob dẫn xuất, dài 16 ký tự HEX. |

Khóa riêng được giữ trong bộ nhớ của form. Fingerprint là 16 ký tự HEX đầu của SHA-256 trên bí mật chung. Khóa DES lấy 8 byte đầu của SHA-256 trên tiền tố `LAB4-DES` ghép với bí mật chung.

Form `frm_DESCS` mở khóa Alice để mã hóa và mở khóa Bob để giải mã. Thuật toán là `DES/CBC/PKCS5Padding`, IV ngẫu nhiên 8 byte được ghép vào đầu bản mã rồi chuyển sang Base64.

Trình tự thực hành gồm các bước sau.

1. Mở `frm_Alice` và `frm_Bob`.
2. Alice bấm **Alice's Key Generate**, sau đó Bob bấm **Bob's Key Generate**.
3. Alice bấm **Bob's Key Display**, Bob bấm **Alice's Key Display**.
4. Cả hai bấm **Make Secret Key** và đối chiếu fingerprint.
5. Cả hai bấm **Encrypt Secret Key** để dẫn xuất và lưu khóa DES theo mã mẫu.
6. Mở `frm_DESCS`, chọn **Open Alice's Key**, nhập văn bản và mã hóa. Xóa ô bản rõ, chọn **Open Bob's Key** rồi giải mã.
7. Thử lưu, mở lại bản mã và giải mã bằng khóa đúng.

Kết quả cần đạt là fingerprint của Alice và Bob trùng nhau, `A.txt` và `B.txt` chứa cùng khóa DES, bản rõ giải mã khớp văn bản ban đầu. Giá trị khóa thay đổi giữa các lần tạo. Nếu tạo lại khóa ở một bên, thực hiện lại chuỗi trao đổi để đồng bộ hai bên.

## Bài 4.2 — Diffie–Hellman qua TCP Socket

Server lắng nghe TCP cổng `12345` và gửi khóa công khai DH khi có Client kết nối. Client tạo cặp khóa với cùng tham số rồi gửi khóa công khai về Server. Hai bên tính bí mật chung và lấy 16 byte đầu của SHA-256 trên tiền tố `LAB4-AES` ghép với bí mật chung làm khóa AES.

Client mã hóa từng thông điệp bằng `AES/GCM/NoPadding` và gửi sang Server. Dữ liệu truyền có dạng Base64 của IV 12 byte ghép với bản mã và tag 16 byte. Server hiển thị bản mã nhận được cùng bản rõ sau giải mã.

| Chế độ | Thành phần | Cách chạy |
| --- | --- | --- |
| Dòng lệnh | `socket_Server`, `socket_Client`, `SocketProtocol` | Chạy Server trước, sau đó Client bằng Run File trong hai tiến trình Java. Nhập thông điệp tại Output của Client, nhập `exit` để ngắt. |
| Giao diện | `frm_socket_Server`, `frm_socket_Client`, `ServerWorker` | Server bấm **Start**, Client bấm **Connect**, nhập thông điệp rồi **Send to Server**. |
| Hai máy | Server và Client trên hai máy hoặc máy ảo có kết nối mạng | Nhập IPv4 của máy Server vào ô Server IP trên Client, dùng cùng cổng. Cho phép Java qua Windows Firewall trên mạng Private khi được hỏi. |

`ServerWorker` xử lý Server ở luồng nền để giao diện tiếp tục phản hồi. Khi Client ngắt, Server tiếp tục chờ kết nối mới. Mỗi lần kết nối thực hiện trao đổi khóa mới.

## SQL Server và lịch sử

| Thông tin | Giá trị |
| --- | --- |
| Server trong SSMS | `127.0.0.1,14333`. |
| Database | `LAB4_DHSocket`. |
| SQL Login | `lab4_user`. |
| Mật khẩu mặc định của lab | `LabUser@2026`. |
| Bảng lịch sử | `dbo.EventHistory`. |
| Quyền tài khoản lab | `SELECT`, `INSERT` trên `dbo.EventHistory`. |

Chạy `01_Tao_CSDL.sql` và `02_Tao_User_SQL.sql` theo mã trong tài liệu bằng tài khoản quản trị SSMS. Bật TCP/IP, đặt cổng `14333` và bật SQL Server and Windows Authentication mode. Nhập thông tin vào `frm_KetNoiSQL`, bấm **Test Connection**, sau đó dùng `frm_LichSu` để xem lịch sử.

Bảng lịch sử gồm `id`, `event_time`, `actor`, `action_name`, `result_status`. Các sự kiện gồm `GENERATE_KEY`, `MAKE_SECRET`, `ENCRYPT`, `START`, `CONNECT`, `SEND`, `RECEIVE`. Phạm vi ghi lịch sử là thông tin sự kiện thao tác. Dùng script `03_Kiem_Tra.sql` để đối chiếu các dòng mới nhất và tổng số sự kiện trong SSMS.

## Các lớp và form cần triển khai

- Lớp dùng chung gồm `CryptoUtil`, `LocalExchange`, `FileTextIO`.
- Lớp kết nối và lịch sử gồm `DbConfig`, `HistoryDao`.
- Phần Socket gồm `SocketProtocol`, `socket_Server`, `socket_Client`, `ServerWorker`.
- Giao diện gồm `frm_Alice`, `frm_Bob`, `frm_DESCS`, `frm_socket_Server`, `frm_socket_Client`, `frm_KetNoiSQL`, `frm_LichSu`, `frm_Menu`.

Trong giai đoạn xây dựng, chạy từng form bằng **Shift+F6**. Sau khi hoàn thành menu, dùng **Shift+F11** để Clean and Build và **F6** để chạy project. Form con dùng `DISPOSE_ON_CLOSE`, menu chính dùng `EXIT_ON_CLOSE`.

## Kiểm thử cần hoàn thành

| Tình huống | Kết quả cần kiểm tra |
| --- | --- |
| Bob Generate trước Alice khi chưa có `A.pub` | Hiện lỗi thiếu tệp khóa công khai. |
| Trao đổi khóa đúng thứ tự | Hai fingerprint và hai khóa DES trùng nhau. |
| Alice mã hóa, Bob giải mã | Khôi phục đúng bản rõ, kể cả tiếng Việt có dấu. |
| Lưu rồi mở bản mã DES | Giải mã lại bằng khóa tương ứng. |
| Chạy Socket dòng lệnh | Hai bên có fingerprint trùng nhau, Server giải mã đúng các thông điệp Client gửi. |
| Chạy Socket Swing | Gửi được văn bản tiếng Việt và giao diện phản hồi khi Server đang chờ kết nối. |
| Disconnect rồi Connect lại | Server tiếp tục nhận thông điệp, phiên kết nối mới có khóa mới. |
| Dừng Server rồi Connect | Client hiển thị lỗi kết nối. |
| Xem lịch sử và truy vấn SSMS | Các sự kiện của bài 4.1 và 4.2 xuất hiện trong `EventHistory`. |

Diffie–Hellman trong bài cần so sánh fingerprint qua kênh khác để kiểm tra trước nguy cơ thay thế khóa công khai. DES là phần minh họa sử dụng khóa chung, còn kênh Socket trong mã mẫu dùng AES-GCM.

## Lỗi thường gặp

| Hiện tượng | Cách kiểm tra |
| --- | --- |
| `Address already in use` | Dừng Server cũ hoặc chọn cổng khác ở cả Server và Client. |
| `Connection refused` | Kiểm tra Server đã Start, IP, cổng và Firewall. |
| Hai fingerprint khác nhau | Thực hiện lại Generate, Display, Make Secret đúng thứ tự ở hai bên. |
| Giao diện đứng hình khi Start | Dùng `ServerWorker` để chạy vòng chờ kết nối ở luồng nền. |
| `No suitable driver found` | Kiểm tra dependency `mssql-jdbc`, Clean and Build lại. |
| Kết nối SQL thất bại | Đối chiếu tài khoản trong SSMS, Mixed Mode, TCP/IP, cổng `14333` và trạng thái dịch vụ SQL Server. |
