@echo off
chcp 65001 >nul
title LojaLock - Compilador Automatico (.exe)
echo ================================================================
echo   LojaLock - Gerador Automatico de Executavel Windows (.exe)
echo ================================================================
echo.

where python >nul 2>&1
if %errorLevel% neq 0 (
    echo [ERRO] Python 3.11+ nao encontrado no PATH.
    echo Baixe em: https://www.python.org/downloads/windows/
    echo IMPORTANTE: Marque a opcao "Add python.exe to PATH" na instalacao.
    pause
    exit /b 1
)

echo [1/4] Criando ambiente virtual isolado (.venv)...
if not exist ".venv" (
    python -m venv .venv
    if %errorLevel% neq 0 (
        echo [ERRO] Falha ao criar ambiente virtual.
        pause
        exit /b 1
    )
)

echo [2/4] Instalando dependencias...
call .venv\Scripts\activate.bat
python -m pip install --upgrade pip >nul
pip install -r requirements.txt
if %errorLevel% neq 0 (
    echo [ERRO] Falha ao instalar dependencias. Verifique sua conexao com a internet.
    pause
    exit /b 1
)

echo [3/4] Compilando LojaLock (--onedir, abertura instantanea, modo Administrador)...
pyinstaller --noconfirm --clean --onedir --noconsole --uac-admin --name LojaLock --icon=assets\lojalock.ico --add-data "assets\lojalock.ico;assets" --collect-all customtkinter main.py
if %errorLevel% neq 0 (
    echo [ERRO] Falha durante a compilacao com PyInstaller.
    pause
    exit /b 1
)

echo [4/4] Concluido com sucesso!
echo.
echo O executavel foi gerado em: %CD%\dist\LojaLock.exe
echo Abrindo a pasta dist...
explorer "%CD%\dist"
pause
