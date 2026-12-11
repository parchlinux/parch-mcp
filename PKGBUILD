# Maintainer: Parch Linux Team <team@parchlinux.com>

pkgname=parch-mcp
pkgver=0.1.0
pkgrel=1
pkgdesc='MCP server for Parch Linux operations, documentation, and package auditing'
arch=('any')
url='https://github.com/parchlinux/parch-mcp'
license=('AGPL-3.0-or-later')
depends=(
    'python'
    'python-mcp'
    'python-httpx'
    'python-beautifulsoup4'
    'python-markdownify'
    'python-starlette'
    'uvicorn'
)
makedepends=('git' 'python-build' 'python-installer' 'python-wheel' 'python-uv-build')
checkdepends=('python-pytest' 'python-pytest-asyncio' 'python-respx')
optdepends=(
    'pacman: host package, update, and integrity tools'
    'systemd: failed unit and journal diagnostics'
)
install=parch-mcp.install
source=("git+https://github.com/parchlinux/parch-mcp.git")
b2sums=('SKIP')

pkgver() {
    cd "$pkgname"
    printf '0.1.0.r%s.g%s' "$(git rev-list --count HEAD)" "$(git rev-parse --short HEAD)"
}

build() {
    cd "$pkgname"
    python -m build --wheel --no-isolation --outdir dist
}

check() {
    cd "$pkgname"
    PYTHONPATH="$PWD/src" python -m pytest -q
}

package() {
    cd "$pkgname"

    python -m installer --destdir="$pkgdir" --prefix=/usr dist/*.whl

    install -Dm644 LICENSE "$pkgdir/usr/share/licenses/$pkgname/LICENSE"
    install -Dm644 README.md "$pkgdir/usr/share/doc/$pkgname/README.md"
    install -Dm644 packaging/parch-mcp.service "$pkgdir/usr/lib/systemd/user/parch-mcp.service"
}
