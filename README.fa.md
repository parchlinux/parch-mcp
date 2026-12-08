<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# parch-ops-server

سرور [Model Context Protocol](https://modelcontextprotocol.io/) مخصوص **Parch Linux**
— با لایسنس AGPL-3.0-or-later — برای عملیات سامانه، جست‌وجوی مستندات و ممیزی بسته‌ها.
(نسخه‌ی اصلی این سند به انگلیسی: [-](README.md))

سرور از صفر نوشته شده است؛ هیچ کدی از سرورهای MCP دیگر کپی یا ترجمه نشده و تمام
وابستگی‌های زمان اجرا لایسنس آزاد دارند.

## قابلیت‌ها

- تشخیص Parch Linux پیش از بازگشت به تشخیص عمومی خانواده‌ی Arch
- خواندن محتوای Parch Wiki (Wiki.js) با بازگشت به Arch Wiki برای موضوعات بالادستی
  و پشتیبانی از locale (مثلاً `fa`)
- جست‌وجوی موضوعات فروم پارچ و رندر رشته‌های Discourse به Markdown
- پرس‌وجوی pacman برای بسته‌ها، به‌روزرسانی‌های در انتظار، مالکیت فایل، صحت فایل‌ها و یتیم‌ها
- تحلیل `/etc/pacman.conf`، `/etc/makepkg.conf` و تاریخچه‌ی `/var/log/pacman.log`
- گزارش دیسک، حافظه، سرویس‌های systemd خراب و خطاهای BOOT
- ابزارهای فقط-خواندنی برای وضعیت واحد systemd (`systemctl show`) و لاگ‌های آن (`journalctl -u`)
- کاوش هم‌زمان آینه‌های Parch و Arch با رتبه‌بندی بر اساس تأخیر
- اخبار Arch Linux برای هشدار پیش از ارتقای کامل سامانه (`-Syu`)
- گزارش بسته‌ها و به‌روزرسانی‌های Flatpak (فقط‌خواندنی)
- جست‌وجوی AUR RPC v5 با امتیاز اعتماد توصیه‌ای و ممیزی **استاتیک** PKGBUILD — بدون اجرا
- دستورهای subprocess محافظت‌شده، timeout صریح، بدون shell، و بررسی sudo بدون رمز
- پیش‌فرض dry-run برای همه‌ی عملیات تغییردهنده؛ حذف یتیم‌ها فقط با `confirm=true`

## الزامات

- پایتون ۳.۱۱ به بالا
- [uv](https://docs.astral.sh/uv/) برای گردش‌کار پیشنهادی
- یک میزبان Parch/Arch برای ابزارهای pacman و systemd
- شبکه برای ابزارهای ویکی، فروم، AUR و آینه‌ها

ابزارهای دانشی و AUR از هر میزبان کلاینتی کار می‌کنند؛ ابزارهای میزبان روی
سامانه‌های غیر Arch خطای ساختاریافته‌ی `unsupported_host` برمی‌گردانند.

## نصب

```bash
cd parch-mcp
uv sync --all-extras
```

## اجرا

```bash
# stdio (پیش‌فرض)
uv run parch-ops-server

# HTTP (Streamable) روی /mcp
uv run parch-ops-server-http

# SSE روی /sse
PARCH_OPS_HTTP_TRANSPORT=sse uv run parch-ops-server-http
```

مثال پیکربندی کلاینت:

```json
{
  "mcpServers": {
    "parch-linux": {
      "command": "uv",
      "args": ["--directory", "/path/to/parch-mcp", "run", "parch-ops-server"]
    }
  }
}
```

### متغیرهای محیطی

| متغیر | پیش‌فرض | توضیح |
| --- | --- | --- |
| `PARCH_OPS_HTTP_HOST` | `127.0.0.1` | آدرس bind |
| `PARCH_OPS_HTTP_PORT` | `8000` | پورت |
| `PARCH_OPS_HTTP_TRANSPORT` | `streamable-http` | `streamable-http` یا `sse` |
| `PARCH_OPS_LOG_LEVEL` | `INFO` | سطح لاگ (به stderr) |
| `PARCH_OPS_CACHE_TTL` | `120` | عمر کش پاسخ‌های شبکه بر حسب ثانیه؛ `0` غیرفعال |

## ابزارها

به جدول کامل ابزارها، منابع و پرامپت‌ها در [README.md](README.md) مراجعه کنید؛
فهرست اصلی شامل ۲۱ ابزار فقط-خواندنی به‌علاوه‌ی `parch_manage_orphans` (با پیش‌فرض dry-run) است.

## مدل امنیتی

- هیچ دستوری با shell اجرا نمی‌شود؛ همه‌چیز `create_subprocess_exec` با timeout سخت است.
- دستورهای ممتاز فقط وقتی اجرا می‌شوند که `sudo -n true` موفق باشد؛ سرور هرگز
  منتظر ورود رمز نمی‌ماند.
- اسکنر PKGBUILD صرفاً توصیه‌ای است و ممکن است خطا داشته باشد؛ قبل از ساخت هر
  بسته، PKGBUILD و منابعش را کامل بخوانید.
- ابزارهای خبری، systemd و Flatpak کاملاً فقط-خواندنی‌اند.
- ارسال پاسخ‌های موفق شبکه در کش کوتاه‌مدت (پیش‌فرض ۱۲۰ ثانیه) انجام می‌شود تا
  به زیرساخت جامعه‌ی پارچ فشار نیاید.
- حذف خودکار یتیم‌ها، بسته‌های محافظت‌شده و پین‌شده را مستثنا می‌کند.

## توسعه

```bash
uv run pytest          # تست‌ها
uv run ruff check .    # لینت
uv run mypy src tests  # تایپ‌چک
```

راهنمای مشارکت: [CONTRIBUTING.md](CONTRIBUTING.md)

## لایسنس

کپی‌رایت (c) ۲۰۲۶ مشارکت‌کنندگان Parch Linux MCP.

`AGPL-3.0-or-later` — بند استفاده از شبکه‌ی AGPL اعمال می‌شود. جزئیات در [LICENSE](LICENSE).
