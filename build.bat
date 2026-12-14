set GOROOT=E:\dev\sdk\go\gopath\pkg\mod\golang.org\toolchain@v0.0.1-go1.26.4.windows-amd64
set GOPATH=E:\dev\dev\sdk\gopath
set CGO_ENABLED=0
set GOARCH=amd64
set GOOS=windows
E:\dev\sdk\go\gopath\pkg\mod\golang.org\toolchain@v0.0.1-go1.26.4.windows-amd64\bin\go.exe build -o E:\dev\project\chrelyonly-port-check\build\windows.exe
set GOARCH=amd64
set GOOS=linux
E:\dev\sdk\go\gopath\pkg\mod\golang.org\toolchain@v0.0.1-go1.26.4.windows-amd64\bin\go.exe build -o E:\dev\project\chrelyonly-port-check\build\linux-amd64
set GOARCH=amd64
set GOOS=darwin
E:\dev\sdk\go\gopath\pkg\mod\golang.org\toolchain@v0.0.1-go1.26.4.windows-amd64\bin\go.exe build -o E:\dev\project\chrelyonly-port-check\build\darwin-amd64
