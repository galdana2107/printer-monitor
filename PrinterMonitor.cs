// Printer Monitor engine: SNMP (Printer MIB RFC 3805 / Host Resources MIB) + PJL over TCP 9100.
// Compiled at runtime by Start-PrinterMonitor.ps1 (Add-Type). No external modules required.
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading.Tasks;
using System.Web.Script.Serialization;

namespace PrinterMonitor
{
    public class Vb { public string Oid; public byte Tag; public object Val; }

    public static class Snmp
    {
        static int reqId = new Random().Next(1000, 1000000);

        static byte[] Len(int n)
        {
            if (n < 128) return new[] { (byte)n };
            if (n < 256) return new byte[] { 0x81, (byte)n };
            return new byte[] { 0x82, (byte)(n >> 8), (byte)n };
        }
        static byte[] Tlv(byte t, byte[] v)
        {
            var l = Len(v.Length);
            var r = new byte[1 + l.Length + v.Length];
            r[0] = t; Buffer.BlockCopy(l, 0, r, 1, l.Length); Buffer.BlockCopy(v, 0, r, 1 + l.Length, v.Length);
            return r;
        }
        static byte[] Cat(IEnumerable<byte[]> parts) { return parts.SelectMany(x => x).ToArray(); }
        static byte[] EncInt(long v)
        {
            var b = new List<byte>();
            while (true)
            {
                b.Insert(0, (byte)(v & 0xFF));
                long nv = v >> 8;
                bool sign = (b[0] & 0x80) != 0;
                if ((nv == 0 && !sign) || (nv == -1 && sign)) break;
                v = nv;
            }
            return Tlv(2, b.ToArray());
        }
        static byte[] EncOid(string oid)
        {
            var p = oid.Trim('.').Split('.').Select(uint.Parse).ToArray();
            var b = new List<byte> { (byte)(p[0] * 40 + p[1]) };
            for (int i = 2; i < p.Length; i++)
            {
                uint x = p[i];
                var t = new List<byte> { (byte)(x & 0x7F) };
                x >>= 7;
                while (x > 0) { t.Insert(0, (byte)((x & 0x7F) | 0x80)); x >>= 7; }
                b.AddRange(t);
            }
            return Tlv(6, b.ToArray());
        }
        static string DecOid(byte[] v)
        {
            if (v.Length == 0) return "";
            var sb = new StringBuilder();
            sb.Append(v[0] / 40).Append('.').Append(v[0] % 40);
            ulong x = 0;
            for (int i = 1; i < v.Length; i++)
            {
                x = (x << 7) | (uint)(v[i] & 0x7F);
                if ((v[i] & 0x80) == 0) { sb.Append('.').Append(x); x = 0; }
            }
            return sb.ToString();
        }
        class Node { public byte Tag; public byte[] Val; }
        static Node Read(byte[] d, ref int pos)
        {
            byte tag = d[pos++];
            int len = d[pos++];
            if ((len & 0x80) != 0) { int n = len & 0x7F; len = 0; for (int i = 0; i < n; i++) len = (len << 8) | d[pos++]; }
            var v = new byte[len]; Buffer.BlockCopy(d, pos, v, 0, len); pos += len;
            return new Node { Tag = tag, Val = v };
        }
        static List<Node> Children(byte[] v) { var l = new List<Node>(); int p = 0; while (p < v.Length) l.Add(Read(v, ref p)); return l; }
        static long DecInt(byte[] v) { long x = (v.Length > 0 && (v[0] & 0x80) != 0) ? -1 : 0; foreach (var b in v) x = (x << 8) | b; return x; }
        static long DecUInt(byte[] v) { ulong x = 0; foreach (var b in v) x = (x << 8) | b; return (long)x; }

        static byte[] Build(int version, string community, byte type, string[] oids, int id, int maxRep)
        {
            var vbs = Cat(oids.Select(o => Tlv(0x30, Cat(new[] { EncOid(o), new byte[] { 5, 0 } }))));
            var pdu = Tlv(type, Cat(new[] { EncInt(id), EncInt(0), EncInt(type == 0xA5 ? maxRep : 0), Tlv(0x30, vbs) }));
            return Tlv(0x30, Cat(new[] { EncInt(version), Tlv(4, Encoding.ASCII.GetBytes(community)), pdu }));
        }
        static bool Parse(byte[] d, out int id, out int err, out List<Vb> vbs)
        {
            id = 0; err = 0; vbs = new List<Vb>();
            try
            {
                int p = 0;
                var msg = Read(d, ref p);
                var f = Children(Children(msg.Val)[2].Val);
                id = (int)DecInt(f[0].Val); err = (int)DecInt(f[1].Val);
                foreach (var vb in Children(f[3].Val))
                {
                    var kv = Children(vb.Val);
                    object val;
                    switch (kv[1].Tag)
                    {
                        case 0x02: val = DecInt(kv[1].Val); break;
                        case 0x04: val = kv[1].Val; break;
                        case 0x06: val = DecOid(kv[1].Val); break;
                        case 0x40: val = string.Join(".", kv[1].Val); break;
                        case 0x41: case 0x42: case 0x43: case 0x46: val = DecUInt(kv[1].Val); break;
                        default: val = null; break;
                    }
                    vbs.Add(new Vb { Oid = DecOid(kv[0].Val), Tag = kv[1].Tag, Val = val });
                }
                return true;
            }
            catch { return false; }
        }

        /// <summary>Returns varbinds, an empty list on SNMP error, or null on timeout.</summary>
        public static List<Vb> Request(string ip, string community, int version, byte type, string[] oids, int timeout = 1200, int retries = 1, int maxRep = 25)
        {
            using (var s = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
            {
                s.ReceiveTimeout = timeout;
                var ep = new IPEndPoint(IPAddress.Parse(ip), 161);
                var buf = new byte[65535];
                for (int a = 0; a <= retries; a++)
                {
                    int id = System.Threading.Interlocked.Increment(ref reqId);
                    s.SendTo(Build(version, community, type, oids, id, maxRep), ep);
                    var deadline = DateTime.UtcNow.AddMilliseconds(timeout);
                    while (DateTime.UtcNow < deadline)
                    {
                        try
                        {
                            EndPoint rep = new IPEndPoint(IPAddress.Any, 0);
                            int n = s.ReceiveFrom(buf, ref rep);
                            var d = new byte[n]; Buffer.BlockCopy(buf, 0, d, 0, n);
                            int rid, err; List<Vb> v;
                            if (Parse(d, out rid, out err, out v) && rid == id) return err != 0 ? new List<Vb>() : v;
                        }
                        catch (SocketException) { break; }
                    }
                }
                return null;
            }
        }

        public static List<Vb> Walk(string ip, string community, int version, string root, int maxRows = 600)
        {
            var res = new List<Vb>();
            string cur = root;
            for (int guard = 0; guard < 200 && res.Count < maxRows; guard++)
            {
                var r = version >= 1
                    ? Request(ip, community, version, 0xA5, new[] { cur })
                    : Request(ip, community, version, 0xA1, new[] { cur });
                if (r == null || r.Count == 0) break;
                bool done = false;
                foreach (var vb in r)
                {
                    if (vb.Tag == 0x82 || !vb.Oid.StartsWith(root + ".")) { done = true; break; }
                    res.Add(vb); cur = vb.Oid;
                }
                if (done) break;
            }
            return res;
        }

        /// <summary>Broadcast-style discovery: one GETNEXT into the Printer MIB per address.</summary>
        public static List<Dictionary<string, object>> Scan(string[] ips, string community, int waitMs)
        {
            var found = new Dictionary<string, Dictionary<string, object>>();
            using (var s = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
            {
                s.ReceiveTimeout = 300;
                int id = System.Threading.Interlocked.Increment(ref reqId);
                var pkt = Build(0, community, 0xA1, new[] { "1.3.6.1.2.1.43", "1.3.6.1.2.1.1.5", "1.3.6.1.2.1.1.1" }, id, 0);
                foreach (var ip in ips)
                {
                    try { s.SendTo(pkt, new IPEndPoint(IPAddress.Parse(ip), 161)); } catch { }
                    System.Threading.Thread.Sleep(1);
                }
                var buf = new byte[65535];
                var deadline = DateTime.UtcNow.AddMilliseconds(waitMs);
                while (DateTime.UtcNow < deadline)
                {
                    try
                    {
                        EndPoint rep = new IPEndPoint(IPAddress.Any, 0);
                        int n = s.ReceiveFrom(buf, ref rep);
                        var d = new byte[n]; Buffer.BlockCopy(buf, 0, d, 0, n);
                        int rid, err; List<Vb> v;
                        if (!Parse(d, out rid, out err, out v) || rid != id || v.Count < 3) continue;
                        if (!v[0].Oid.StartsWith("1.3.6.1.2.1.43.")) continue;
                        var ip = ((IPEndPoint)rep).Address.ToString();
                        found[ip] = new Dictionary<string, object> {
                            { "ip", ip }, { "name", Engine.Str(v[1].Val) }, { "descr", Engine.Str(v[2].Val) } };
                    }
                    catch (SocketException) { }
                }
            }
            return found.Values.OrderBy(x => Engine.IpKey((string)x["ip"])).ToList();
        }
    }

    public static class Pjl
    {
        public static Dictionary<string, object> Query(string ip, int timeoutMs = 2500)
        {
            var r = new Dictionary<string, object>();
            try
            {
                using (var c = new TcpClient())
                {
                    var ar = c.BeginConnect(ip, 9100, null, null);
                    if (!ar.AsyncWaitHandle.WaitOne(1500)) { r["available"] = false; r["error"] = "Port 9100 did not respond"; return r; }
                    c.EndConnect(ar);
                    var ns = c.GetStream();
                    string uel = "\x1b%-12345X";
                    var cmd = uel + "@PJL\r\n@PJL INFO ID\r\n@PJL INFO STATUS\r\n@PJL INFO PAGECOUNT\r\n" + uel;
                    var b = Encoding.ASCII.GetBytes(cmd);
                    ns.Write(b, 0, b.Length); ns.Flush();
                    var sb = new StringBuilder();
                    var buf = new byte[8192];
                    var deadline = DateTime.UtcNow.AddMilliseconds(timeoutMs);
                    ns.ReadTimeout = 700;
                    while (DateTime.UtcNow < deadline)
                    {
                        try
                        {
                            int n = ns.Read(buf, 0, buf.Length);
                            if (n <= 0) break;
                            sb.Append(Encoding.ASCII.GetString(buf, 0, n));
                            if (sb.ToString().Contains("PAGECOUNT") && sb.ToString().TrimEnd().EndsWith("\f")) break;
                        }
                        catch (System.IO.IOException) { if (sb.Length > 0) break; }
                    }
                    string raw = sb.ToString().Replace("\f", "\n").Trim();
                    r["raw"] = raw;
                    r["available"] = raw.Length > 0;
                    if (raw.Length == 0) { r["error"] = "Device returned no PJL data (readback disabled)"; return r; }
                    var lines = raw.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries).Select(x => x.Trim()).ToList();
                    string section = "";
                    foreach (var l in lines)
                    {
                        if (l.StartsWith("@PJL INFO ", StringComparison.OrdinalIgnoreCase)) { section = l.Substring(10).Trim().ToUpper(); continue; }
                        if (section == "ID" && !r.ContainsKey("id")) r["id"] = l.Trim('"');
                        else if (section == "PAGECOUNT" && !r.ContainsKey("pagecount")) r["pagecount"] = l.Replace("PAGECOUNT=", "").Trim();
                        else if (section == "STATUS")
                        {
                            int eq = l.IndexOf('=');
                            if (eq > 0) r["status_" + l.Substring(0, eq).Trim().ToLower()] = l.Substring(eq + 1).Trim().Trim('"');
                        }
                    }
                }
            }
            catch (Exception ex) { r["available"] = false; r["error"] = ex.Message; }
            return r;
        }
    }

    public static class Engine
    {
        public static string Str(object v)
        {
            if (v == null) return null;
            var b = v as byte[];
            if (b != null)
            {
                var s = Encoding.UTF8.GetString(b).Replace("\0", "").Trim();
                if (s.Contains("�")) s = Encoding.GetEncoding(1252).GetString(b).Replace("\0", "").Trim();
                return s;
            }
            return v.ToString();
        }
        public static long Num(object v, long def = -99) { if (v is long) return (long)v; return def; }
        public static long IpKey(string ip) { var p = ip.Split('.').Select(long.Parse).ToArray(); return (p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3]; }

        static bool Tcp(string ip, int port, int ms)
        {
            try { using (var c = new TcpClient()) { var ar = c.BeginConnect(ip, port, null, null); bool ok = ar.AsyncWaitHandle.WaitOne(ms); if (ok) c.EndConnect(ar); return ok; } }
            catch { return false; }
        }

        // Group walk results into rows keyed by index suffix: table[index][column]
        static SortedDictionary<string, Dictionary<int, object>> Table(List<Vb> rows, string entry)
        {
            var t = new SortedDictionary<string, Dictionary<int, object>>(Comparer<string>.Create((a, b) =>
            {
                var pa = a.Split('.'); var pb = b.Split('.');
                for (int i = 0; i < Math.Min(pa.Length, pb.Length); i++)
                {
                    long x, y; long.TryParse(pa[i], out x); long.TryParse(pb[i], out y);
                    if (x != y) return x.CompareTo(y);
                }
                return pa.Length.CompareTo(pb.Length);
            }));
            foreach (var r in rows)
            {
                var rest = r.Oid.Substring(entry.Length + 1);
                int dot = rest.IndexOf('.');
                if (dot < 0) continue;
                int col = int.Parse(rest.Substring(0, dot));
                string idx = rest.Substring(dot + 1);
                if (!t.ContainsKey(idx)) t[idx] = new Dictionary<int, object>();
                t[idx][col] = r.Val;
            }
            return t;
        }
        static object Col(Dictionary<int, object> row, int c) { object v; return row.TryGetValue(c, out v) ? v : null; }

        static readonly string[] ErrorBits = {
            "Low paper", "Out of paper", "Low toner", "Out of toner", "Door open", "Paper jam", "Offline", "Service required",
            "Input tray missing", "Output tray missing", "Supply missing", "Output tray nearly full", "Output tray full",
            "Input tray empty", "Preventive maintenance overdue" };

        static string SupplyType(long t)
        {
            switch (t)
            {
                case 3: return "Toner"; case 4: return "Waste toner"; case 5: return "Ink"; case 6: return "Ink cartridge";
                case 8: return "Waste ink"; case 9: return "Drum (OPC)"; case 10: return "Developer"; case 15: return "Fuser";
                case 16: return "Corona wire"; case 18: return "Cleaning roller"; case 20: return "Transfer belt"; case 21: return "Toner cartridge";
                case 32: return "Staples"; case 33: return "Transfer unit"; default: return "Supply";
            }
        }
        static string PaperSize(long dimUnit, long feed, long xfeed)
        {
            if (feed <= 0 || xfeed <= 0) return null;
            double f = dimUnit == 4 ? feed / 1000.0 : feed * 0.00254, x = dimUnit == 4 ? xfeed / 1000.0 : xfeed * 0.00254;
            double a = Math.Min(f, x), b = Math.Max(f, x);
            var sizes = new[] {
                Tuple.Create("Letter", 215.9, 279.4), Tuple.Create("Legal", 215.9, 355.6), Tuple.Create("Ledger 11x17", 279.4, 431.8),
                Tuple.Create("A4", 210.0, 297.0), Tuple.Create("A3", 297.0, 420.0), Tuple.Create("A5", 148.0, 210.0),
                Tuple.Create("Statement", 139.7, 215.9), Tuple.Create("Executive", 184.2, 266.7), Tuple.Create("12x18", 304.8, 457.2),
                Tuple.Create("SRA3", 320.0, 450.0), Tuple.Create("B4", 257.0, 364.0), Tuple.Create("B5", 182.0, 257.0) };
            foreach (var s in sizes) if (Math.Abs(a - s.Item2) < 4 && Math.Abs(b - s.Item3) < 4) return s.Item1;
            return string.Format("{0:0}x{1:0} mm", a, b);
        }

        public static Dictionary<string, object> QueryPrinter(string ip, string label, string community, bool pjl)
        {
            var p = new Dictionary<string, object>();
            p["ip"] = ip; p["label"] = label; p["checked"] = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
            var issues = new List<Dictionary<string, object>>();
            Action<string, string> issue = (sev, msg) => { if (!issues.Any(i => (string)i["msg"] == msg)) issues.Add(new Dictionary<string, object> { { "sev", sev }, { "msg", msg } }); };

            int ver = 1;
            var probe = Snmp.Request(ip, community, 1, 0xA0, new[] { "1.3.6.1.2.1.1.1.0" }, 700, 0);
            if (probe == null) { ver = 0; probe = Snmp.Request(ip, community, 0, 0xA0, new[] { "1.3.6.1.2.1.1.1.0" }); }
            if (probe == null)
            {
                bool web = Tcp(ip, 80, 800) || Tcp(ip, 443, 800);
                bool raw = Tcp(ip, 9100, 800);
                p["online"] = web || raw;
                p["snmp"] = false;
                p["state"] = (web || raw) ? "warning" : "offline";
                issue((web || raw) ? "warning" : "error", (web || raw) ? "Responds on the network but not via SNMP (check SNMP community)" : "No response on the network (powered off or IP changed)");
                if (pjl && raw) p["pjl"] = Pjl.Query(ip);
                p["issues"] = issues;
                return p;
            }
            p["online"] = true; p["snmp"] = true; p["snmpVersion"] = ver == 1 ? "v2c" : "v1";

            var scalars = new Dictionary<string, string> {
                { "sysDescr", "1.3.6.1.2.1.1.1.0" }, { "sysUpTime", "1.3.6.1.2.1.1.3.0" }, { "sysContact", "1.3.6.1.2.1.1.4.0" },
                { "sysName", "1.3.6.1.2.1.1.5.0" }, { "sysLocation", "1.3.6.1.2.1.1.6.0" } };
            var sv = new Dictionary<string, object>();
            if (ver == 1)
            {
                var r = Snmp.Request(ip, community, 1, 0xA0, scalars.Values.ToArray());
                if (r != null) for (int i = 0; i < r.Count && i < scalars.Count; i++) sv[scalars.Keys.ElementAt(i)] = r[i].Val;
            }
            else foreach (var kv in scalars) { var r = Snmp.Request(ip, community, 0, 0xA0, new[] { kv.Value }); if (r != null && r.Count > 0) sv[kv.Key] = r[0].Val; }

            p["name"] = Str(Col2(sv, "sysName"));
            p["description"] = Str(Col2(sv, "sysDescr"));
            p["location"] = Str(Col2(sv, "sysLocation"));
            p["contact"] = Str(Col2(sv, "sysContact"));
            long up = Num(Col2(sv, "sysUpTime"));
            if (up > 0) { var ts = TimeSpan.FromMilliseconds(up * 10); p["uptime"] = string.Format("{0}d {1}h {2}m", (int)ts.TotalDays, ts.Hours, ts.Minutes); }

            // Host Resources: device + printer status
            var hrDev = Table(Snmp.Walk(ip, community, ver, "1.3.6.1.2.1.25.3.2.1"), "1.3.6.1.2.1.25.3.2.1");
            var hrPrn = Table(Snmp.Walk(ip, community, ver, "1.3.6.1.2.1.25.3.5.1"), "1.3.6.1.2.1.25.3.5.1");
            string pidx = hrPrn.Keys.FirstOrDefault();
            if (pidx != null)
            {
                var row = hrPrn[pidx];
                long ps = Num(Col(row, 1));
                p["printerStatus"] = ps == 3 ? "Idle (ready)" : ps == 4 ? "Printing" : ps == 5 ? "Warming up" : ps == 1 ? "Other" : "Unknown";
                p["printerStatusCode"] = ps;
                var eb = Col(row, 2) as byte[];
                var errs = new List<string>();
                if (eb != null)
                    for (int i = 0; i < eb.Length * 8 && i < ErrorBits.Length; i++)
                        if ((eb[i / 8] & (0x80 >> (i % 8))) != 0) errs.Add(ErrorBits[i]);
                p["errorFlags"] = errs;
                foreach (var e in errs) issue(e.StartsWith("Poco") || e.Contains("casi") || e.Contains("Mantenimiento") ? "warning" : "error", e);
                if (hrDev.ContainsKey(pidx))
                {
                    var d = hrDev[pidx];
                    p["model"] = Str(Col(d, 3));
                    long ds = Num(Col(d, 5));
                    p["deviceStatus"] = ds == 2 ? "Running" : ds == 3 ? "Warning" : ds == 4 ? "Testing" : ds == 5 ? "Down" : "Unknown";
                    p["deviceStatusCode"] = ds;
                    if (ds == 5) issue("error", "Device reports DOWN status");
                }
            }

            // Printer MIB general
            var gen = Table(Snmp.Walk(ip, community, ver, "1.3.6.1.2.1.43.5.1.1"), "1.3.6.1.2.1.43.5.1.1");
            if (gen.Count > 0) { var g = gen.First().Value; p["serial"] = Str(Col(g, 17)); p["printerName"] = Str(Col(g, 16)); }

            // Counters
            var mk = Table(Snmp.Walk(ip, community, ver, "1.3.6.1.2.1.43.10.2.1"), "1.3.6.1.2.1.43.10.2.1");
            if (mk.Count > 0) p["pageCount"] = Num(Col(mk.First().Value, 4));

            // Colorants (for supply colour)
            var colorants = new Dictionary<string, string>();
            foreach (var c in Snmp.Walk(ip, community, ver, "1.3.6.1.2.1.43.12.1.1.4"))
            {
                var idx = c.Oid.Substring("1.3.6.1.2.1.43.12.1.1.4.".Length);
                colorants[idx.Substring(idx.IndexOf('.') + 1)] = Str(c.Val);
            }

            // Supplies
            var supplies = new List<Dictionary<string, object>>();
            foreach (var kv in Table(Snmp.Walk(ip, community, ver, "1.3.6.1.2.1.43.11.1.1"), "1.3.6.1.2.1.43.11.1.1"))
            {
                var r = kv.Value;
                long cls = Num(Col(r, 4)), type = Num(Col(r, 5)), max = Num(Col(r, 8)), lvl = Num(Col(r, 9)), cidx = Num(Col(r, 3));
                string desc = Str(Col(r, 6));
                string col; colorants.TryGetValue(cidx.ToString(), out col);
                int pct = -1;
                if (max > 0 && lvl >= 0) pct = (int)Math.Round(Math.Min(100.0, lvl * 100.0 / max));
                else if (max == 100 && lvl >= 0) pct = (int)lvl;
                string levelText = pct >= 0 ? pct + "%" : lvl == -3 ? "In stock (OK)" : lvl == -2 ? "Unknown" : lvl == 0 ? "Empty" : lvl.ToString();
                bool receptacle = cls == 4;
                var s = new Dictionary<string, object> {
                    { "description", desc }, { "type", SupplyType(type) }, { "colorant", col }, { "max", max }, { "level", lvl },
                    { "percent", pct }, { "levelText", levelText }, { "receptacle", receptacle } };
                if (receptacle) { if (pct >= 90) issue("warning", desc + " nearly full (" + pct + "%)"); }
                else if (pct >= 0 && pct <= 5 || lvl == 0) issue("error", desc + " empty or nearly empty (" + levelText + ")");
                else if (pct >= 0 && pct <= 15) issue("warning", desc + " low (" + levelText + ")");
                supplies.Add(s);
            }
            p["supplies"] = supplies;

            // Input trays (paper)
            var trays = new List<Dictionary<string, object>>();
            foreach (var kv in Table(Snmp.Walk(ip, community, ver, "1.3.6.1.2.1.43.8.2.1"), "1.3.6.1.2.1.43.8.2.1"))
            {
                var r = kv.Value;
                long max = Num(Col(r, 9)), cur = Num(Col(r, 10)), st = Num(Col(r, 11));
                string name = Str(Col(r, 13)); string descr = Str(Col(r, 18));
                if (string.IsNullOrEmpty(name)) name = descr;
                if (string.IsNullOrEmpty(name)) name = "Tray " + kv.Key.Split('.').Last();
                int pct = (max > 0 && cur >= 0) ? (int)Math.Round(Math.Min(100.0, cur * 100.0 / max)) : -1;
                string lvlText = pct >= 0 ? pct + "% (" + cur + "/" + max + " sheets)" : cur == -3 ? "Has paper" : cur == -2 ? "Unknown" : cur == 0 ? "Empty" : cur.ToString();
                string media = Str(Col(r, 12));
                string size = PaperSize(Num(Col(r, 3)), Num(Col(r, 4)), Num(Col(r, 5)));
                bool unavailable = st >= 0 && (st & 1) != 0;
                bool empty = cur == 0;
                trays.Add(new Dictionary<string, object> {
                    { "name", name }, { "description", descr }, { "media", media }, { "size", size }, { "max", max }, { "current", cur },
                    { "percent", pct }, { "levelText", lvlText }, { "statusCode", st }, { "mediaType", Str(Col(r, 21)) }, { "empty", empty } });
                if (empty && !name.ToLower().Contains("bypass") && !name.ToLower().Contains("multi") && !name.ToLower().Contains("manual")) issue("warning", name + " out of paper");
                else if (pct >= 0 && pct <= 10 && cur > 0) issue("warning", name + " low on paper (" + lvlText + ")");
            }
            p["trays"] = trays;

            // Output bins
            var outs = new List<Dictionary<string, object>>();
            foreach (var kv in Table(Snmp.Walk(ip, community, ver, "1.3.6.1.2.1.43.9.2.1"), "1.3.6.1.2.1.43.9.2.1"))
            {
                var r = kv.Value;
                string name = Str(Col(r, 7)); if (string.IsNullOrEmpty(name)) name = Str(Col(r, 12));
                long max = Num(Col(r, 4)), rem = Num(Col(r, 5));
                outs.Add(new Dictionary<string, object> { { "name", string.IsNullOrEmpty(name) ? "Output " + kv.Key.Split('.').Last() : name }, { "max", max }, { "remaining", rem } });
            }
            p["outputs"] = outs;

            // Front panel display text
            var display = Snmp.Walk(ip, community, ver, "1.3.6.1.2.1.43.16.5.1.2").Select(v => Str(v.Val)).Where(s => !string.IsNullOrWhiteSpace(s)).ToList();
            p["display"] = display;

            // Active alerts
            var alerts = new List<Dictionary<string, object>>();
            foreach (var kv in Table(Snmp.Walk(ip, community, ver, "1.3.6.1.2.1.43.18.1.1"), "1.3.6.1.2.1.43.18.1.1"))
            {
                var r = kv.Value;
                long sev = Num(Col(r, 2)), code = Num(Col(r, 7));
                string d = Str(Col(r, 8));
                string sevText = sev == 3 ? "critical" : sev == 4 || sev == 5 ? "warning" : "info";
                alerts.Add(new Dictionary<string, object> { { "severity", sevText }, { "code", code }, { "description", d } });
                if (!string.IsNullOrEmpty(d) && sev == 3) issue("error", d); else if (!string.IsNullOrEmpty(d) && (sev == 4 || sev == 5)) issue("warning", d);
            }
            p["alerts"] = alerts;

            // MAC address
            foreach (var v in Snmp.Walk(ip, community, ver, "1.3.6.1.2.1.2.2.1.6"))
            {
                var b = v.Val as byte[];
                if (b != null && b.Length == 6 && b.Any(x => x != 0)) { p["mac"] = BitConverter.ToString(b).Replace('-', ':'); break; }
            }

            // Canon private counters (iR-ADV): 1.3.6.1.4.1.1602.1.11.1.3.1.4.<counter id>
            var canon = Snmp.Walk(ip, community, ver, "1.3.6.1.4.1.1602.1.11.1.3.1.4", 60);
            if (canon.Count > 0)
            {
                var names = new Dictionary<string, string> {
                    { "101", "Total" }, { "102", "Total (large count 2)" }, { "103", "Large total" }, { "104", "Small total" },
                    { "105", "Color total" }, { "108", "Black & white total" }, { "109", "Black & white (large count 2)" },
                    { "124", "Color (large count 2)" }, { "201", "Copies total" }, { "301", "Prints total" }, { "501", "Scans total" } };
                var cc = new List<Dictionary<string, object>>();
                foreach (var v in canon)
                {
                    var id = v.Oid.Substring("1.3.6.1.4.1.1602.1.11.1.3.1.4.".Length);
                    string n; if (!names.TryGetValue(id, out n)) n = "Counter " + id;
                    cc.Add(new Dictionary<string, object> { { "id", id }, { "name", n }, { "value", Num(v.Val, 0) } });
                }
                p["counters"] = cc;
            }

            if (pjl) p["pjl"] = Pjl.Query(ip);

            p["issues"] = issues;
            p["state"] = issues.Any(i => (string)i["sev"] == "error") ? "error" : issues.Count > 0 ? "warning" : "ok";
            return p;
        }
        static object Col2(Dictionary<string, object> d, string k) { object v; return d.TryGetValue(k, out v) ? v : null; }

        public static string QueryAll(string[] ips, string[] labels, string community, bool pjl)
        {
            var results = new Dictionary<string, object>[ips.Length];
            Parallel.For(0, ips.Length, new ParallelOptions { MaxDegreeOfParallelism = 16 }, i =>
            {
                try { results[i] = QueryPrinter(ips[i], labels[i], community, pjl); }
                catch (Exception ex) { results[i] = new Dictionary<string, object> { { "ip", ips[i] }, { "label", labels[i] }, { "state", "offline" }, { "error", ex.Message } }; }
            });
            return Json(new Dictionary<string, object> { { "generated", DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") }, { "printers", results } });
        }
        public static string ScanJson(string[] ips, string community, int waitMs) { return Json(Snmp.Scan(ips, community, waitMs)); }
        public static string Json(object o) { return new JavaScriptSerializer { MaxJsonLength = int.MaxValue }.Serialize(o); }
    }
}
