// DynamicHost.cs - BSM317 Bilgisayar Aglari projesi (C# 5)
// Kullanim: DynamicHost [MAC] [dhcpSunucuIp]
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;

class DynamicHost
{
    // DHCP mesaj turleri (option 53)
    const byte DISCOVER = 1, OFFER = 2, REQUEST = 3, ACK = 5, NAK = 6, RELEASE = 7;

    const int ServerPort = 67, ClientPort = 68;
    const int TimeoutMs = 2000, Attempts = 3;

    static byte[] mac;
    static IPAddress dhcpServer = IPAddress.Parse("127.0.0.2");   // varsayilan sunucu
    static IPAddress currentIp = IPAddress.Any;                   // 0.0.0.0
    static IPAddress serverId = null;                             // lease veren sunucu
    static DateTime leaseExpires;
    static Socket socket;
    static readonly Random random = new Random(Guid.NewGuid().GetHashCode());

    static int Main(string[] args)
    {
        try
        {
            mac = args.Length > 0 ? ParseMac(args[0]) : RandomMac();
            if (args.Length > 1) dhcpServer = IPAddress.Parse(args[1]);
            socket = OpenSocket();
        }
        catch (Exception ex)
        {
            Console.WriteLine("Baslatilamadi: " + ex.Message);
            return 1;
        }

        while (true)
        {
            Console.Write(">");
            string line = Console.ReadLine();
            if (line == null) break;
            line = line.Trim();
            CheckExpiry();
            try
            {
                if (line == "exit" || line == "quit") break;
                else if (line == "show ip") Console.WriteLine(currentIp);
                else if (line == "echo" || line.StartsWith("echo ")) Console.WriteLine(line.Substring(4).TrimStart());
                else if (line == "dhcp") Acquire();
                else if (line == "dhcp renew") Renew();
                else if (line == "dhcp release") Release();
                else if (line.Length > 0) Console.WriteLine("Unknown command: " + line);
            }
            catch (SocketException ex) { Console.WriteLine("Network error: " + ex.Message); }
        }
        socket.Close();
        return 0;
    }

    // Once standart 68 portu denenir. Ayni makinede ikinci istemci varsa bos bir port alinir.
    static Socket OpenSocket()
    {
        Socket s = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        try
        {
            s.ExclusiveAddressUse = true;
            s.Bind(new IPEndPoint(IPAddress.Loopback, ClientPort));
        }
        catch (SocketException)
        {
            s.Close();
            s = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            s.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        }
        return s;
    }

    static void CheckExpiry()
    {
        if (serverId != null && DateTime.UtcNow >= leaseExpires)
        {
            Console.WriteLine("Lease expired.");
            Reset();
        }
    }

    static void Reset()
    {
        currentIp = IPAddress.Any;
        serverId = null;
    }

    // ---------- DHCP islemleri ----------
    static void Acquire()
    {
        if (serverId != null)
        {
            Console.WriteLine("Already have " + currentIp + " (use: dhcp renew / dhcp release)");
            return;
        }
        uint xid = NewXid();

        // 1) DISCOVER -> OFFER
        byte[] discover = BuildMessage(DISCOVER, xid, IPAddress.Any, null, null);
        Reply offer = Exchange(discover, dhcpServer, xid, OFFER);
        if (offer == null) { Console.WriteLine("No DHCP offer received."); return; }
        if (offer.ServerId == null) { Console.WriteLine("Invalid offer."); return; }

        // 2) REQUEST -> ACK (ayni xid, option 50 ve 54 ile)
        byte[] request = BuildMessage(REQUEST, xid, IPAddress.Any, offer.YourIp, offer.ServerId);
        Reply ack = Exchange(request, dhcpServer, xid, ACK);
        if (ack == null) { Console.WriteLine("No DHCPACK received."); return; }
        if (ack.Type == NAK) { Console.WriteLine("DHCPNAK received."); return; }
        Apply(ack);
        Console.WriteLine("Assigned IP: " + currentIp + " / Mask: " + ack.Mask + " / GW: " + ack.Gateway);
    }

    static void Renew()
    {
        if (serverId == null) { Console.WriteLine("No lease to renew."); return; }
        uint xid = NewXid();
        // RENEWING: ciaddr dolu, option 50 ve 54 yok, dogrudan sunucuya unicast
        byte[] request = BuildMessage(REQUEST, xid, currentIp, null, null);
        Reply reply = Exchange(request, serverId, xid, ACK);
        if (reply == null) { Console.WriteLine("Server did not respond, keeping current lease."); return; }
        if (reply.Type == NAK)
        {
            Console.WriteLine("DHCPNAK: address dropped. Run 'dhcp' again.");
            Reset();
            return;
        }
        Apply(reply);
        Console.WriteLine("Lease renewed: " + currentIp + " (" + reply.LeaseSeconds + "s)");
    }

    static void Release()
    {
        if (serverId == null) { Console.WriteLine("No lease to release."); return; }
        byte[] release = BuildMessage(RELEASE, NewXid(), currentIp, null, serverId);
        socket.SendTo(release, new IPEndPoint(serverId, ServerPort));   // cevap beklenmez
        Console.WriteLine("Released " + currentIp);
        Reset();
    }

    static void Apply(Reply ack)
    {
        currentIp = ack.YourIp;
        serverId = ack.ServerId ?? dhcpServer;
        leaseExpires = DateTime.UtcNow.AddSeconds(ack.LeaseSeconds);
    }

    // ---------- Gonderme / alma ----------
    class Reply
    {
        public byte Type;
        public IPAddress YourIp, ServerId, Mask, Gateway;
        public uint LeaseSeconds;
    }

    // Mesaji gonderir, beklenen turde (ya da NAK) cevap gelene kadar bekler; zaman asiminda tekrar dener
    static Reply Exchange(byte[] message, IPAddress server, uint xid, byte expected)
    {
        byte[] buffer = new byte[1500];
        for (int attempt = 0; attempt < Attempts; attempt++)
        {
            socket.SendTo(message, new IPEndPoint(server, ServerPort));
            Stopwatch watch = Stopwatch.StartNew();
            while (watch.ElapsedMilliseconds < TimeoutMs)
            {
                int wait = (int)(TimeoutMs - watch.ElapsedMilliseconds);
                if (wait <= 0 || !socket.Poll(wait * 1000, SelectMode.SelectRead)) break;
                EndPoint remote = new IPEndPoint(IPAddress.Any, 0);
                int length;
                try { length = socket.ReceiveFrom(buffer, ref remote); }
                catch (SocketException) { break; }        // sunucu kapali: tekrar dene
                Reply r = ParseReply(buffer, length, xid);
                if (r != null && (r.Type == expected || (expected == ACK && r.Type == NAK))) return r;
            }
        }
        return null;
    }

    // ---------- Paket hazirlama ve cozme ----------
    static byte[] BuildMessage(byte type, uint xid, IPAddress ciaddr, IPAddress requestedIp, IPAddress server)
    {
        byte[] p = new byte[300];
        p[0] = 1;                                           // op: BOOTREQUEST
        p[1] = 1;                                           // htype: Ethernet
        p[2] = 6;                                           // hlen
        Array.Copy(UIntBytes(xid), 0, p, 4, 4);             // xid
        Array.Copy(ciaddr.GetAddressBytes(), 0, p, 12, 4);  // ciaddr
        Array.Copy(mac, 0, p, 28, 6);                       // chaddr
        p[236] = 99; p[237] = 130; p[238] = 83; p[239] = 99;   // magic cookie

        int i = 240;
        i = AddOption(p, i, 53, new byte[] { type });                         // mesaj turu
        byte[] clientId = new byte[7];
        clientId[0] = 1;
        Array.Copy(mac, 0, clientId, 1, 6);
        i = AddOption(p, i, 61, clientId);                                    // client identifier
        if (requestedIp != null) i = AddOption(p, i, 50, requestedIp.GetAddressBytes());  // istenen IP
        if (server != null) i = AddOption(p, i, 54, server.GetAddressBytes());            // secilen sunucu
        if (type != RELEASE) i = AddOption(p, i, 55, new byte[] { 1, 3, 6, 51 });         // istenen parametreler
        p[i] = 255;                                                           // end
        return p;
    }

    static int AddOption(byte[] p, int i, byte code, byte[] value)
    {
        p[i++] = code;
        p[i++] = (byte)value.Length;
        Array.Copy(value, 0, p, i, value.Length);
        return i + value.Length;
    }

    static Reply ParseReply(byte[] p, int length, uint xid)
    {
        if (length < 240 || p[0] != 2) return null;                   // BOOTREPLY degil
        if (ReadUInt(p, 4) != xid) return null;                       // bizim islemimiz degil
        for (int k = 0; k < 6; k++) if (p[28 + k] != mac[k]) return null;
        if (p[236] != 99 || p[237] != 130 || p[238] != 83 || p[239] != 99) return null;

        Dictionary<byte, byte[]> o = new Dictionary<byte, byte[]>();
        int i = 240;
        while (i < length && p[i] != 255)
        {
            byte code = p[i++];
            if (code == 0) continue;
            if (i >= length) break;
            int len = p[i++];
            if (i + len > length) break;
            byte[] value = new byte[len];
            Array.Copy(p, i, value, 0, len);
            o[code] = value;
            i += len;
        }
        if (!o.ContainsKey(53) || o[53].Length != 1) return null;

        Reply r = new Reply();
        r.Type = o[53][0];
        byte[] yiaddr = new byte[4];
        Array.Copy(p, 16, yiaddr, 0, 4);
        r.YourIp = new IPAddress(yiaddr);
        r.ServerId = OptionIp(o, 54);
        r.Mask = OptionIp(o, 1);
        r.Gateway = OptionIp(o, 3);
        if (o.ContainsKey(51) && o[51].Length == 4) r.LeaseSeconds = ReadUInt(o[51], 0);
        return r;
    }

    static IPAddress OptionIp(Dictionary<byte, byte[]> o, byte code)
    {
        return o.ContainsKey(code) && o[code].Length == 4 ? new IPAddress(o[code]) : null;
    }

    // ---------- Yardimcilar ----------
    static uint ReadUInt(byte[] b, int i)
    {
        return (uint)(b[i] << 24 | b[i + 1] << 16 | b[i + 2] << 8 | b[i + 3]);
    }

    static byte[] UIntBytes(uint v)
    {
        return new byte[] { (byte)(v >> 24), (byte)(v >> 16), (byte)(v >> 8), (byte)v };
    }

    static uint NewXid()
    {
        byte[] b = new byte[4];
        random.NextBytes(b);
        return ReadUInt(b, 0);
    }

    static byte[] ParseMac(string text)
    {
        string[] parts = text.Split(':', '-');
        if (parts.Length != 6) throw new FormatException("MAC bicimi: AA:BB:CC:DD:EE:FF");
        byte[] m = new byte[6];
        for (int i = 0; i < 6; i++) m[i] = Convert.ToByte(parts[i], 16);
        return m;
    }

    static byte[] RandomMac()
    {
        byte[] m = new byte[6];
        using (RandomNumberGenerator rng = RandomNumberGenerator.Create()) rng.GetBytes(m);
        m[0] = (byte)((m[0] & 0xFE) | 0x02);   // unicast, locally administered
        return m;
    }
}
