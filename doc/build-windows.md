WINDOWS BUILD NOTES
====================

Below are notes on how to build Mastercoin Core (including Mastercoin-Qt /
`omnicore-qt.exe`) for 64-bit Windows.

The options known to work for building Mastercoin Core for Windows are:

* On Linux (e.g. Ubuntu 24.04), using the [Mingw-w64](https://www.mingw-w64.org/) cross-compiler toolchain and the `depends/` build system.
* On Windows, using [Windows Subsystem for Linux (WSL)](https://docs.microsoft.com/windows/wsl/about) with Ubuntu and Mingw-w64.
* On Windows, using [Microsoft Visual Studio](https://www.visualstudio.com). See [README.md](/build_msvc/README.md).

Other options which may work, but which have not been extensively tested are (please contribute instructions):

* On Windows, using a POSIX compatibility layer application such as [cygwin](https://www.cygwin.com/) or [msys2](https://www.msys2.org/).

Installing Windows Subsystem for Linux
---------------------------------------

Follow the upstream installation instructions, available [here](https://docs.microsoft.com/windows/wsl/install-win10).

Cross-compilation for Ubuntu and Windows Subsystem for Linux
------------------------------------------------------------

The steps below can be performed on Ubuntu (22.04 / 24.04) or WSL. The `depends`
system will also work on other Linux distributions, however the commands for
installing the toolchain will be different.

First, install the general dependencies:

    sudo apt-get update
    sudo apt-get install -y build-essential libtool autotools-dev automake pkg-config bsdmainutils curl git python3 zip

A host toolchain (`build-essential`) is necessary because some dependency
packages need to build host utilities that are used in the build process.

See [dependencies.md](dependencies.md) for a complete overview.

If you want to build the Windows installer (`*-win64-setup.exe`) with `make deploy`, install [NSIS](https://nsis.sourceforge.io/Main_Page):

    sudo apt-get install -y nsis

Acquire the source in the usual way:

    git clone https://github.com/mastercoin-MSC/mastercoin-core.git
    cd mastercoin-core

## Building for 64-bit Windows

Install the 64-bit mingw-w64 POSIX cross-compilation toolchain:

```sh
sudo apt-get install -y g++-mingw-w64-x86-64-posix
```

On Ubuntu 22.04 / 24.04, verify that the default `x86_64-w64-mingw32-g++` points to the POSIX threading variant (required for `std::thread` / `std::mutex`):

```sh
sudo update-alternatives --set x86_64-w64-mingw32-g++ /usr/bin/x86_64-w64-mingw32-g++-posix
sudo update-alternatives --set x86_64-w64-mingw32-gcc /usr/bin/x86_64-w64-mingw32-gcc-posix
```

Note that for WSL the Mastercoin Core source path MUST be somewhere in the Linux filesystem (for
example `~/mastercoin-core`), AND not under `/mnt/c/` or `/mnt/d/`. Otherwise autoconf scripts can fail.

Additional WSL Note: WSL support for [launching Win32 applications](https://docs.microsoft.com/en-us/archive/blogs/wsl/windows-and-ubuntu-interoperability#launching-win32-applications-from-within-wsl)
allows `Autoconf` configure scripts to execute Windows Portable Executable files, which can cause
unexpected behaviour during the build. Temporarily disable Win32 binfmt interop during the build on WSL:

    PATH=$(echo "$PATH" | sed -e 's/:\/mnt.*//g') # strip Windows %PATH% entries (WSL only)
    sudo bash -c "echo 0 > /proc/sys/fs/binfmt_misc/status" # WSL only

Build `depends` (includes Qt5, Boost, libevent, BDB 4.8, SQLite, QRencode) and Mastercoin Core:

    make -C depends HOST=x86_64-w64-mingw32 -j"$(nproc)"
    ./autogen.sh
    CONFIG_SITE="$PWD/depends/x86_64-w64-mingw32/share/config.site" ./configure --prefix=/ --disable-bench
    make -j"$(nproc)"

On WSL, re-enable Win32 interop after the build finishes:

    sudo bash -c "echo 1 > /proc/sys/fs/binfmt_misc/status" # WSL only

## Depends system

For further documentation on the depends system see [README.md](../depends/README.md) in the depends directory.

Installation and Packaging
--------------------------

To stage the compiled executables (`omnicored.exe`, `omnicore-cli.exe`, `omnicore-qt.exe`, `bitcoin-tx.exe`, `bitcoin-wallet.exe`, `bitcoin-util.exe`):

    make install DESTDIR=/path/to/staging

To build the Windows NSIS installer (`omnicore-<version>-win64-setup.exe`, requires `nsis` and tests enabled so `test_omnicore.exe` is built):

    make deploy

## Automated Windows release packaging

`.github/workflows/release.yml` includes a `build-windows-x86_64` job that runs the `mingw-w64` + `depends` + `nsis` cross-build on `ubuntu-24.04` and publishes both the NSIS installer (`*-win64-setup.exe`) and a portable `.zip` archive with `SHA256SUMS`.

