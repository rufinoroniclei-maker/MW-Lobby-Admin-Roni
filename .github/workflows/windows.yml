name: Build Windows EXE (C++ / Qt)

on:
  push:
    branches: [main, master]
  pull_request:
    branches: [main, master]
  workflow_dispatch:

jobs:
  build:
    runs-on: windows-latest
    steps:
      - name: Checkout
        uses: actions/checkout@v4

      - name: Install Qt 6
        uses: jurplel/install-qt-action@v4
        with:
          version: '6.8.3'
          host: windows
          target: desktop
          arch: win64_msvc2022_64
          modules: ''
          cache: true

      - name: Configure MSVC environment
        uses: ilammy/msvc-dev-cmd@v1
        with:
          arch: x64

      - name: Install Ninja
        run: choco install ninja -y

      - name: Download Npcap SDK
        shell: pwsh
        run: |
          $url = "https://npcap.com/dist/npcap-sdk-1.17.zip"
          $zip = "$env:RUNNER_TEMP\npcap-sdk.zip"
          $dest = "$env:RUNNER_TEMP\npcap-sdk"
          Invoke-WebRequest $url -OutFile $zip
          Expand-Archive $zip $dest -Force
          "NPCAP_INCLUDE_DIR=$dest\Include" | Out-File -FilePath $env:GITHUB_ENV -Append
          "NPCAP_LIB_DIR=$dest\Lib\x64" | Out-File -FilePath $env:GITHUB_ENV -Append

      - name: Configure
        run: cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DNPCAP_INCLUDE_DIR="$env:NPCAP_INCLUDE_DIR" -DNPCAP_LIBRARY="$env:NPCAP_LIB_DIR\wpcap.lib" -DPACKET_LIBRARY="$env:NPCAP_LIB_DIR\Packet.lib"

      - name: Build
        run: cmake --build build --config Release

      - name: Deploy Qt runtime
        shell: pwsh
        run: |
          $exe = "build\MW-Lobby-Admin-Roni.exe"
          if (!(Test-Path $exe)) { throw "Executável não encontrado: $exe" }
          windeployqt --release --compiler-runtime $exe

      - name: Upload artifact
        uses: actions/upload-artifact@v4
        with:
          name: MW-Lobby-Admin-Roni-Windows-x64
          path: |
            build/MW-Lobby-Admin-Roni.exe
            build/*.dll
            build/platforms/
            build/styles/
