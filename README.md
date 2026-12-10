# manage-cf

CLI untuk mengelola blocklist DNS di Cloudflare Gateway. Aplikasi ini ditulis dengan F# dan .NET 11 serta mendukung Windows, Linux, dan macOS. Antarmuka TUI tidak disertakan; pengoperasian dilakukan melalui command line.

## Mulai cepat

Buat profile default, lihat pengaturannya, lalu periksa resource Cloudflare:

```sh
manage-cf config --init
manage-cf config --show
manage-cf status
```

Sebelum menjalankan `status`, `sync`, atau `delete`, siapkan kredensial Cloudflare melalui environment variable atau masukkan saat diminta dari terminal interaktif.

## Perintah

| Perintah | Fungsi |
| --- | --- |
| `config` | Tampilkan bantuan konfigurasi. |
| `config --init` | Buat profile default; gagal jika file konfigurasi sudah ada. |
| `config --show` | Tampilkan pengaturan yang tersimpan. Tidak menampilkan kredensial. |
| `config --edit` | Edit pengaturan secara interaktif. Tekan Enter untuk mempertahankan nilai saat ini. |
| `status` | Baca ringkasan managed lists, policies, orphan lists, dan konflik nama. Tidak mengubah resource. |
| `sync` | Unduh dan validasi upstream, sinkronkan shard dan policy, verifikasi hasil, lalu hapus shard obsolete yang dikelola aplikasi. |
| `delete` | Hapus managed policies dan lists setelah konfirmasi. |
| `delete --yes` | Lewati prompt konfirmasi penghapusan. Gunakan hanya setelah memeriksa profile dan target. |

Perintah `delete` meminta konfirmasi dengan mengetik persis `DELETE <list-prefix>`. `--yes` atau `-y` hanya berlaku untuk `delete`. Gunakan `manage-cf --help` untuk bantuan umum atau `manage-cf <command> --help` untuk bantuan command; opsi yang tidak dikenal, tidak relevan, atau berlebih menghasilkan error.

## Menjalankan dari source

Persyaratan: .NET 11 SDK.

```sh
dotnet build
dotnet run -- config --init
dotnet run -- status
```

Argumen untuk aplikasi diberikan setelah `--` pada `dotnet run`, misalnya `dotnet run -- config --show`.

## Native AOT dan platform

Native AOT aktif pada project. Untuk membuat executable Release bagi OS dan arsitektur mesin build:

```sh
dotnet publish -c Release
```

Atau tentukan RID yang sesuai dengan OS tempat publish dijalankan:

```sh
dotnet publish -c Release -r win-x64
dotnet publish -c Release -r linux-x64
dotnet publish -c Release -r osx-arm64
```

Native AOT memerlukan toolchain C/C++ yang dibutuhkan .NET pada mesin build. Project memilih optimasi ukuran binary (`OptimizationPreference=Size`); ini dapat memberi sedikit tradeoff pada kecepatan CPU dibanding optimasi kecepatan, sementara command ini dominan menunggu I/O jaringan. Publish Native AOT lintas OS tidak didukung; jalankan publish terpisah pada setiap OS target. Hasilnya berada di `bin/Release/net11.0/<RID>/publish/` (`manage-cf.exe` di Windows, `manage-cf` di Linux/macOS).

Project tidak mendeklarasikan package NuGet pihak ketiga. .NET SDK tetap diperlukan untuk build, dan toolchain native diperlukan untuk Native AOT.

## Konfigurasi

Lokasi default menggunakan .NET `Environment.SpecialFolder.ApplicationData`:

- Windows: `%APPDATA%\manage-cf\config.json`
- Linux: `~/.config/manage-cf/config.json`
- macOS: `~/Library/Application Support/manage-cf/config.json`

Gunakan `CF_MANAGER_CONFIG` untuk memilih file lain. Path yang diawali `~` atau `~/` diperluas ke home directory user saat ini.

Nilai default profile:

| Pengaturan | Nilai awal |
| --- | --- |
| Prefix nama list | `oisd-small` |
| URL upstream | `https://small.oisd.nl/domainswild2` |
| Jumlah shard | `100` |
| Worker paralel | `6` |
| Policy precedence | Otomatis |
| Minimum jumlah domain upstream | `100` |
| Minimum retention ratio | `0.8` |
| Strict verification | `false` |
| Nama policy | Dibuat otomatis dari prefix |

Perubahan jumlah shard dapat membuat sinkronisasi menambah atau menghapus resource. Periksa inventory Cloudflare sebelum mengubah nilainya.

## Kredensial dan environment variables

Pengaturan operasional hanya berasal dari file konfigurasi yang dikelola melalui `manage-cf config`. Environment variable tidak meng-override prefix list, nama policy, upstream, shard, worker, precedence, batas domain, retention ratio, atau strict verification.

Dua environment variable tersedia untuk kredensial Cloudflare dan satu untuk memilih lokasi konfigurasi:

| Variable | Fungsi |
| --- | --- |
| `CF_ACCOUNT_ID` | Cloudflare account ID untuk `sync`, `status`, dan `delete`. |
| `CF_API_TOKEN` | Cloudflare API token untuk operasi Gateway. |
| `CF_MANAGER_CONFIG` | Path alternatif file konfigurasi. |

Jika kredensial tidak disetel, aplikasi meminta input dari terminal interaktif. API token dibaca tanpa menampilkan karakter dan kredensial tidak disimpan ke file konfigurasi. Untuk penggunaan non-interaktif, sediakan kredensial melalui environment variable.

## Pengaman sinkronisasi

- URL upstream harus menggunakan HTTPS. Redirect diikuti dan respons HTML ditolak.
- Sinkronisasi dibatalkan bila jumlah domain di bawah batas minimum atau turun di bawah retention ratio yang dikonfigurasi.
- Resource dengan nama yang bertabrakan tetapi tidak memiliki ownership marker tidak akan diubah atau dihapus; konflik membatalkan operasi.
- Daftar dan policy diverifikasi setelah sinkronisasi. Penghapusan shard obsolete dilakukan setelah policy diperbarui dan diverifikasi.
- Koneksi upstream dibatasi 10 detik dan total request .NET 90 detik. Ini mirip, tetapi tidak identik dengan timeout connect/read Python Requests.
- Error validasi atau API ditampilkan di console dan menghasilkan exit code non-zero.
