@echo off
setlocal
cd /d "%~dp0"
echo Building C Engine with GCC / Clang...
where gcc >nul 2>&1
if %ERRORLEVEL% equ 0 (
    gcc -std=c99 -Wall -Wextra -O2 -Iinclude -o c_engine.exe src/url_parser.c src/lexical.c src/rule_engine.c src/main.c -lm
    goto done
)

where clang >nul 2>&1
if %ERRORLEVEL% equ 0 (
    clang -std=c99 -Wall -Wextra -O2 -Iinclude -o c_engine.exe src/url_parser.c src/lexical.c src/rule_engine.c src/main.c -lm
    goto done
)

set WINGET_GCC="C:\Users\nelab\AppData\Local\Microsoft\WinGet\Packages\MartinStorsjo.LLVM-MinGW.UCRT_Microsoft.Winget.Source_8wekyb3d8bbwe\llvm-mingw-20261020-ucrt-x86_64\bin\gcc.exe"
if exist %WINGET_GCC% (
    %WINGET_GCC% -std=c99 -Wall -Wextra -O2 -Iinclude -o c_engine.exe src/url_parser.c src/lexical.c src/rule_engine.c src/main.c -lm
    goto done
)

echo Warning: No C compiler found in PATH.
exit /b 1

:done
echo C Engine build successful: c_engine.exe

