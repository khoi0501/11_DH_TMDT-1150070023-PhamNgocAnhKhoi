DT071 – HỆ THỐNG PHÁT HIỆN VÀ BẢO VỆ THÔNG TIN NHẠY CẢM TRONG LOG

1. Giới thiệu Project

Project DT071 được xây dựng nhằm phát hiện và bảo vệ các thông tin nhạy cảm có thể bị rò rỉ trong log ứng dụng, chẳng hạn như mật khẩu, API Key, Access Token và các thông tin xác thực khác.

Hệ thống sử dụng phương pháp Context-Aware Hybrid kết hợp với các bộ phát hiện khác để nhận diện thông tin nhạy cảm. Ngoài chức năng quét và phát hiện, chương trình còn hỗ trợ che thông tin nhạy cảm, theo dõi file log theo thời gian thực và ghi log dưới định dạng JSON an toàn.

Project sử dụng bộ dữ liệu Prowl Secrets Corpus để phục vụ quá trình tiền xử lý, huấn luyện và đánh giá kết quả phát hiện.

2. Hướng dẫn cài đặt

Yêu cầu: Python 3.10 trở lên.

Bước 1: Tải project về máy và giải nén.

Bước 2: Mở Terminal tại thư mục project.

Bước 3: Cài đặt các thư viện cần thiết bằng lệnh:

pip install -r requirements.txt

Bước 4: Kiểm tra thư mục dataset/ và data/ đã có dữ liệu cần thiết trước khi chạy chương trình.

3. Hướng dẫn chạy chương trình

Để mở giao diện menu tương tác trên Terminal, sử dụng lệnh:

python src/cli.py

Để chạy toàn bộ quy trình xử lý và đánh giá hệ thống, sử dụng:

python src/cli.py demo

Ngoài ra, có thể sử dụng các chức năng riêng lẻ:

Quét file log để phát hiện thông tin nhạy cảm:

python src/cli.py scan path/to/app.log

Che thông tin nhạy cảm trong file log:

python src/cli.py redact path/to/app.log -m tag -o path/to/app_clean.log

Theo dõi file log theo thời gian thực:

python src/cli.py watch path/to/app.log

Xem danh mục phân loại thông tin nhạy cảm:

python src/cli.py taxonomy
