@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"

echo ============================================================
echo   XHS 9.57.0 Pure-Protocol Web Console - Windows EXE Builder
echo ============================================================

where python >nul 2>&1
if errorlevel 1 (
    echo [ERROR] 未找到 python 命令，请先安装 Python 3.10+ 并加入 PATH。
    pause
    exit /b 1
)

python -c "import PyInstaller" >nul 2>&1
if errorlevel 1 (
    echo [INFO] 正在安装 PyInstaller...
    python -m pip install pyinstaller
    if errorlevel 1 (
        echo [ERROR] PyInstaller 安装失败，请检查网络连接。
        pause
        exit /b 1
    )
)

python -X utf8 build_exe.py --smoke-test %*
if errorlevel 1 (
    echo.
    echo [ERROR] 打包失败，请查看上方日志。
    pause
    exit /b 1
)

echo.
echo [OK] 打包完成：dist\XHS-Console.exe（可直接双击运行，数据保存在同级 dynamic\ 目录）
pause
