// DHCPServer.cs - BSM317 Bilgisayar Aglari projesi (C# 5)
// Kullanim: DHCPServer [ipAdresi] [konfigurasyonDosyasi]
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;

class DHCPServer
{
    // DHCP mesaj turleri (option 53)
    const byte DISCOVER = 1, OFFER = 2, REQUEST = 3, ACK = 5, NAK = 6, RELEASE = 7;

    // Varsayilan degerler (konfigurasyon dosyasi ile degistirilebilir)
    static IPAddress serverIp = IPAddress.Parse("127.0.0.2");
    static int port = 67;
    static IPAddress poolStart = IPAddress.Parse("127.0.0.100");
    static IPAddress poolEnd = IPAddress.Parse("127.0.0.150");
    static int leaseSeconds = 3600;
    static IPAddress mask = IPAddress.Parse("255.255.255.0");
    static IPAddress gateway = IPAddress.Parse("127.0.0.1");
    static IPAddress dns = IPAddress.Parse("127.0.0.3");
    const int OfferSeconds = 30;   // OFFER edilen adres bu kadar sure ayrilir

    class Lease
    {
        public uint Ip;
        public DateTime Expires;   // UTC
        public bool Bound;         // false: sadece OFFER, true: ACK verildi
    }

    static readonly Dictionary<string, Lease> leases = new Dictionary<string, Lease>();  // anahtar: MAC
    static readonly object sync = new object();
    static readonly object consoleLock = new object();
    static Socket socket;
    static volatile bool stopping = false;

    static int Main(string[] args)
    {
        try
        {
            string configFile = args.Length > 1 ? args[1] : "DHCPServer.conf";
            LoadConfig(configFile);
            if (args.Length > 0) serverIp = IPAddress.Parse(args[0]);   // arguman dosyadan onceliklidir
            if (ToUInt(poolStart) > ToUInt(poolEnd) || leaseSeconds <= 0)
                throw new FormatException("gecersiz havuz araligi ya da lease suresi");

            socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            socket.Bind(new IPEndPoint(serverIp, port));
        }
        catch (Exception ex)
        {
            Console.WriteLine("Baslatilamadi: " + ex.Message);
            return 1;
        }

        Console.WriteLine("DHCP listening on UDP " + serverIp + ":" + port +
                          " (Pool: " + poolStart + " - " + poolEnd + ")");
        Thread listener = new Thread(Listen);
        listener.IsBackground = true;
        listener.Start();
        CommandLoop();
        stopping = true;
        socket.Close();
        return 0;
    }

    // ---------- Host komutlari ----------
    static void CommandLoop()
    {
        while (true)
        {
            Console.Write(">");
            string line = Console.ReadLine();
            if (line == null) break;
            line = line.Trim();
            if (line == "exit" || line == "quit") break;
            else if (line == "show ip") Console.WriteLine(serverIp);
            else if (line == "echo" || line.StartsWith("echo ")) Console.WriteLine(line.Substring(4).TrimStart());
            else if (line == "show leases") ShowLeases();
            else if (line.Length > 0) Console.WriteLine("Unknown command: " + line);
        }
    }

    static void ShowLeases()
    {
        lock (sync)
        {
            RemoveExpired();
            int count = 0;
            foreach (KeyValuePair<string, Lease> p in leases)
            {
                if (!p.Value.Bound) continue;
                Console.WriteLine(p.Key + " -> " + ToIp(p.Value.Ip) + " (UTC exp: " +
                                  p.Value.Expires.ToString("HH:mm:ss", CultureInfo.InvariantCulture) + ")");
                count++;
            }
            if (count == 0) Console.WriteLine("No active leases.");
        }
    }

    static void Log(string message)
    {
        lock (consoleLock)
        {
            Console.WriteLine();
            Console.WriteLine(message);
            Console.Write(">");
        }
    }

    // ---------- Paket alma ----------
    static void Listen()
    {
        byte[] buffer = new byte[1500];
        while (!stopping)
        {
            try
            {
                EndPoint remote = new IPEndPoint(IPAddress.Any, 0);
                int length = socket.ReceiveFrom(buffer, ref remote);
                Handle(buffer, length, (IPEndPoint)remote);
            }
            catch (ObjectDisposedException) { return; }
            catch (SocketException ex)
            {
                // Windows: kapanmis bir istemciye gonderim sonrasi ConnectionReset gelir, yok sayilir
                if (stopping) return;
                if (ex.SocketErrorCode != SocketError.ConnectionReset) Log("Socket error: " + ex.Message);
            }
            catch (ThreadAbortException) { return; }
            catch (Exception ex) { if (stopping) return; Log("Hata: " + ex.Message); }
        }
    }

    static void Handle(byte[] p, int length, IPEndPoint remote)
    {
        // En az 236 bayt BOOTP basligi + 4 bayt magic cookie
        if (length < 240 || p[0] != 1 || p[1] != 1 || p[2] != 6) return;   // op, htype, hlen
        if (p[236] != 99 || p[237] != 130 || p[238] != 83 || p[239] != 99) return;

        Dictionary<byte, byte[]> options = ParseOptions(p, length);
        if (!options.ContainsKey(53) || options[53].Length != 1) return;
        byte type = options[53][0];

        string mac = BitConverter.ToString(p, 28, 6).Replace('-', ':');     // chaddr
        uint ciaddr = ReadUInt(p, 12);
        uint requested = options.ContainsKey(50) && options[50].Length == 4 ? ReadUInt(options[50], 0) : 0;
        uint serverId = options.ContainsKey(54) && options[54].Length == 4 ? ReadUInt(options[54], 0) : 0;

        if (type == DISCOVER) HandleDiscover(p, mac, requested, remote);
        else if (type == REQUEST) HandleRequest(p, mac, ciaddr, requested, serverId, remote);
        else if (type == RELEASE) HandleRelease(mac, ciaddr, serverId);
    }

    static void HandleDiscover(byte[] p, string mac, uint requested, IPEndPoint remote)
    {
        uint ip;
        lock (sync)
        {
            RemoveExpired();
            Lease lease;
            if (leases.TryGetValue(mac, out lease))
            {
                ip = lease.Ip;                              // ayni MAC ayni adresi alir
                if (!lease.Bound) lease.Expires = DateTime.UtcNow.AddSeconds(OfferSeconds);
            }
            else
            {
                ip = FindFreeIp(requested);
                if (ip != 0)
                {
                    lease = new Lease();
                    lease.Ip = ip;
                    lease.Expires = DateTime.UtcNow.AddSeconds(OfferSeconds);
                    leases[mac] = lease;
                }
            }
        }
        if (ip == 0) { Log("DHCPDISCOVER from " + mac + " -> havuzda bos adres yok"); return; }
        Send(BuildReply(p, OFFER, ip), remote);
        Log("DHCPDISCOVER from " + mac + " -> DHCPOFFER " + ToIp(ip));
    }

    static void HandleRequest(byte[] p, string mac, uint ciaddr, uint requested, uint serverId, IPEndPoint remote)
    {
        // Istemci baska bir sunucuyu sectiyse ayirdigimiz adresi geri al
        if (serverId != 0 && serverId != ToUInt(serverIp))
        {
            lock (sync)
            {
                Lease other;
                if (leases.TryGetValue(mac, out other) && !other.Bound) leases.Remove(mac);
            }
            return;
        }

        uint wanted = requested != 0 ? requested : ciaddr;   // SELECTING: option 50, RENEW: ciaddr
        bool ok;
        lock (sync)
        {
            RemoveExpired();
            Lease lease;
            ok = leases.TryGetValue(mac, out lease) && lease.Ip == wanted;
            if (ok)
            {
                lease.Bound = true;
                lease.Expires = DateTime.UtcNow.AddSeconds(leaseSeconds);
            }
        }

        if (ok)
        {
            Send(BuildReply(p, ACK, wanted), remote);
            Log("DHCPREQUEST from " + mac + " -> DHCPACK " + ToIp(wanted) + " (" + leaseSeconds + "s)");
        }
        else
        {
            Send(BuildReply(p, NAK, 0), remote);
            Log("DHCPREQUEST from " + mac + " -> DHCPNAK " + ToIp(wanted));
        }
    }

    static void HandleRelease(string mac, uint ciaddr, uint serverId)
    {
        if (serverId != 0 && serverId != ToUInt(serverIp)) return;
        bool removed = false;
        lock (sync)
        {
            Lease lease;
            if (leases.TryGetValue(mac, out lease) && lease.Ip == ciaddr)
                removed = leases.Remove(mac);
        }
        // RELEASE mesajina cevap gonderilmez
        Log("DHCPRELEASE from " + mac + (removed ? " -> released " : " -> kayit bulunamadi ") + ToIp(ciaddr));
    }

    // ---------- Havuz ----------
    static void RemoveExpired()
    {
        List<string> expired = new List<string>();
        foreach (KeyValuePair<string, Lease> p in leases)
            if (p.Value.Expires <= DateTime.UtcNow) expired.Add(p.Key);
        foreach (string mac in expired) leases.Remove(mac);
    }

    static bool IsUsed(uint ip)
    {
        if (ip == ToUInt(serverIp) || ip == ToUInt(gateway) || ip == ToUInt(dns)) return true;
        foreach (Lease l in leases.Values)
            if (l.Ip == ip) return true;
        return false;
    }

    static uint FindFreeIp(uint preferred)
    {
        uint start = ToUInt(poolStart), end = ToUInt(poolEnd);
        if (preferred >= start && preferred <= end && !IsUsed(preferred)) return preferred;
        for (uint ip = start; ip <= end; ip++)
            if (!IsUsed(ip)) return ip;
        return 0;
    }

    // ---------- Paket hazirlama ----------
    static byte[] BuildReply(byte[] request, byte type, uint yiaddr)
    {
        byte[] r = new byte[300];
        r[0] = 2;                                   // op: BOOTREPLY
        r[1] = 1;                                   // htype: Ethernet
        r[2] = 6;                                   // hlen: MAC uzunlugu
        Array.Copy(request, 4, r, 4, 4);            // xid: istekteki ile ayni
        Array.Copy(request, 10, r, 10, 2);          // flags
        if (type == ACK) Array.Copy(request, 12, r, 12, 4);   // ciaddr
        WriteUInt(r, 16, yiaddr);                   // yiaddr: istemciye verilen IP
        if (type != NAK) WriteUInt(r, 20, ToUInt(serverIp));  // siaddr
        Array.Copy(request, 28, r, 28, 16);         // chaddr
        r[236] = 99; r[237] = 130; r[238] = 83; r[239] = 99;  // magic cookie

        int i = 240;
        i = AddOption(r, i, 53, new byte[] { type });              // mesaj turu
        i = AddOption(r, i, 54, serverIp.GetAddressBytes());       // server identifier
        if (type != NAK)
        {
            i = AddOption(r, i, 51, UIntBytes((uint)leaseSeconds));            // lease suresi
            i = AddOption(r, i, 58, UIntBytes((uint)leaseSeconds / 2));        // T1 (yenileme)
            i = AddOption(r, i, 59, UIntBytes((uint)(leaseSeconds * 7L / 8))); // T2 (rebinding)
            i = AddOption(r, i, 1, mask.GetAddressBytes());        // subnet mask
            i = AddOption(r, i, 3, gateway.GetAddressBytes());     // router
            i = AddOption(r, i, 6, dns.GetAddressBytes());         // DNS sunucusu
        }
        r[i] = 255;                                                // end
        return r;
    }

    static void Send(byte[] data, IPEndPoint remote)
    {
        // Loopback'te broadcast kullanilamadigi icin cevap, istegin geldigi adres ve porta gonderilir
        socket.SendTo(data, remote);
    }

    static int AddOption(byte[] p, int i, byte code, byte[] value)
    {
        p[i++] = code;
        p[i++] = (byte)value.Length;
        Array.Copy(value, 0, p, i, value.Length);
        return i + value.Length;
    }

    static Dictionary<byte, byte[]> ParseOptions(byte[] p, int length)
    {
        Dictionary<byte, byte[]> options = new Dictionary<byte, byte[]>();
        int i = 240;
        while (i < length && p[i] != 255)
        {
            byte code = p[i++];
            if (code == 0) continue;                 // pad
            if (i >= length) break;
            int len = p[i++];
            if (i + len > length) break;             // bozuk paket
            byte[] value = new byte[len];
            Array.Copy(p, i, value, 0, len);
            options[code] = value;
            i += len;
        }
        return options;
    }

    // ---------- Yardimcilar (network byte order = big-endian) ----------
    static uint ReadUInt(byte[] b, int i)
    {
        return (uint)(b[i] << 24 | b[i + 1] << 16 | b[i + 2] << 8 | b[i + 3]);
    }

    static byte[] UIntBytes(uint v)
    {
        return new byte[] { (byte)(v >> 24), (byte)(v >> 16), (byte)(v >> 8), (byte)v };
    }

    static void WriteUInt(byte[] b, int i, uint v) { Array.Copy(UIntBytes(v), 0, b, i, 4); }
    static uint ToUInt(IPAddress ip) { return ReadUInt(ip.GetAddressBytes(), 0); }
    static IPAddress ToIp(uint v) { return new IPAddress(UIntBytes(v)); }

    static void LoadConfig(string path)
    {
        if (!File.Exists(path))
        {
            Console.WriteLine(path + " bulunamadi, varsayilan degerler kullaniliyor.");
            return;
        }
        foreach (string raw in File.ReadAllLines(path, Encoding.UTF8))
        {
            string line = raw.Trim();
            if (line.Length == 0 || line.StartsWith("#")) continue;
            int eq = line.IndexOf('=');
            if (eq < 0) continue;
            string key = line.Substring(0, eq).Trim().ToLowerInvariant();
            string value = line.Substring(eq + 1).Trim();
            if (key == "ip") serverIp = IPAddress.Parse(value);
            else if (key == "port") port = int.Parse(value);
            else if (key == "pool_start") poolStart = IPAddress.Parse(value);
            else if (key == "pool_end") poolEnd = IPAddress.Parse(value);
            else if (key == "lease_time") leaseSeconds = int.Parse(value);
            else if (key == "mask") mask = IPAddress.Parse(value);
            else if (key == "gateway") gateway = IPAddress.Parse(value);
            else if (key == "dns") dns = IPAddress.Parse(value);
        }
    }
}
