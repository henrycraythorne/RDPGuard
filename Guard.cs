using System;
using System.Collections.Generic;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.ServiceProcess;
using System.Threading;
using System.Xml.Linq;
[assembly: System.Reflection.AssemblyVersion("3.1.0.0")]

partial class Guard : ServiceBase {
    const string Block = "BlockedIPs.txt", Trust = "TrustedIPs.txt", State = "History.xml";
    const string Group = "RdpGuard.Local.1";
    static readonly long Window = TimeSpan.FromMinutes(10).Ticks;
    static bool network;
    static void Log(string message) {
        try {
            if (File.Exists("Guard.log") && new FileInfo("Guard.log").Length > 4194304) {
                File.Delete("Guard.old.log");
                File.Move("Guard.log","Guard.old.log");
            }
            File.AppendAllText("Guard.log",DateTime.UtcNow.ToString("o")+" "+message+Environment.NewLine);
        } catch { }
    }
    static string Address(string s) {
        IPAddress a;
        if (String.IsNullOrWhiteSpace(s) || s.Contains("%") || !IPAddress.TryParse(s,out a)) return null;
        if (!s.Contains(":") && a.ToString()!=s) return null;
        if (a.IsIPv4MappedToIPv6) a=a.MapToIPv4();
        byte first=a.GetAddressBytes()[0];
        if (IPAddress.IsLoopback(a) || a.Equals(IPAddress.IPv6Any) || a.IsIPv6Multicast ||
            (a.AddressFamily==System.Net.Sockets.AddressFamily.InterNetwork && (first==0 || first>=224))) return null;
        return a.ToString();
    }
    static HashSet<string> Parse(string input) {
        var result=new HashSet<string>();
        foreach(string line in input.Split('\n')) {
            string s=line.Split('#')[0].Trim();
            if(s=="") continue;
            string ip=Address(s);
            if(ip==null) throw new FormatException("Invalid IP entry: "+s);
            result.Add(ip);
        }
        return result;
    }
    static string Source(string xml) {
        string type=null,ip=null;
        foreach(var d in XElement.Parse(xml).Descendants().Where(x=>x.Name.LocalName=="Data")) {
            string name=(string)d.Attribute("Name");
            if(name=="LogonType") type=d.Value;
            if(name=="IpAddress") ip=d.Value;
        }
        return type=="10" || (network && type=="3") ? Address(ip) : null;
    }
    class History {
        public long cursor;
        public Dictionary<string,List<long>> hits=new Dictionary<string,List<long>>();
        public bool Hit(string ip,long time) {
            List<long> list;
            if(!hits.TryGetValue(ip,out list)) hits[ip]=list=new List<long>();
            list.RemoveAll(t=>t<time-Window);
            list.Add(time);
            if(list.Count<5) return false;
            hits.Remove(ip);
            return true;
        }
        public void Save() {
            var root=new XElement("History",new XAttribute("cursor",cursor),
                hits.SelectMany(pair=>pair.Value.Select(t=>new XElement("Hit",new XAttribute("ip",pair.Key),t))));
            root.Save(State+".tmp");
            if(File.Exists(State)) File.Replace(State+".tmp",State,null);
            else File.Move(State+".tmp",State);
        }
        public static History Load() {
            var h=new History();
            if(File.Exists(State)) {
                var root=XElement.Load(State);
                h.cursor=(long)root.Attribute("cursor");
                foreach(var e in root.Elements("Hit")) h.Hit((string)e.Attribute("ip"),(long)e);
            }
            return h;
        }
    }
    static bool ReadEvents(History h, HashSet<string> blocked,HashSet<string> trusted,List<string> additions,string channel="Security") {
        long now=DateTime.UtcNow.Ticks;
        bool changed=false;
        foreach(var ip in h.hits.Keys.ToArray()) {
            var times=h.hits[ip];
            if(times.RemoveAll(t=>t<now-Window)>0) changed=true;
            if(times.Count==0 || trusted.Contains(ip) || blocked.Contains(ip)) { h.hits.Remove(ip); changed=true; }
        }
        var records=new List<Tuple<long,long,string>>();
        var query=new EventLogQuery(channel,PathType.LogName,
            "*[System[Provider[@Name='Microsoft-Windows-Security-Auditing'] and EventID=4625 and TimeCreated[timediff(@SystemTime) <= 600000]]]");
        query.ReverseDirection=true;
        using(var reader=new EventLogReader(query)) {
            while(true) using(var e=reader.ReadEvent()) {
                if(e==null) break;
                long id=e.RecordId.Value;
                if(records.Count==0 && id<h.cursor) h.cursor=0;
                if(id<=h.cursor) break;
                records.Add(Tuple.Create(id,e.TimeCreated.Value.ToUniversalTime().Ticks,Source(e.ToXml())));
            }
        }
        records.Reverse();
        return Apply(h,blocked,trusted,additions,records) || changed;
    }
    static bool Apply(History h,HashSet<string> blocked,HashSet<string> trusted,List<string> additions,IEnumerable<Tuple<long,long,string>> records) {
        bool seen=false;
        foreach(var item in records) {
            if(item.Item1<=h.cursor) continue;
            seen=true;
            h.cursor=item.Item1;
            string ip=item.Item3;
            if(ip==null || trusted.Contains(ip) || blocked.Contains(ip)) continue;
            if(h.Hit(ip,item.Item2)) { additions.Add(ip); blocked.Add(ip); }
        }
        return seen;
    }
    static dynamic Com(string name) { return Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg."+name,true)); }
    static Dictionary<string,string> Plan(IEnumerable<string> ips) {
        var result=new Dictionary<string,string>();
        int i=0;
        foreach(var batch in ips.GroupBy(ip=>i++/100))
            foreach(string direction in new[]{"Inbound","Outbound"})
                result.Add("RdpGuard "+direction+" "+batch.Key,String.Join(",",batch));
        return result;
    }
    const int AnyProtocol=256;
    static int Direction(string name) { return name.StartsWith("RdpGuard Inbound ")?1:2; }
    static object MakeRule(string name,string addresses) {
        dynamic r=Com("FwRule");
        r.Name=name; r.Grouping=Group; r.Protocol=AnyProtocol;
        r.Direction=Direction(name); r.Action=0; r.Profiles=Int32.MaxValue;
        r.RemoteAddresses=addresses; r.Enabled=true;
        return r;
    }
    static void Sync(HashSet<string> ips) {
        dynamic rules=Com("FwPolicy2").Rules;
        var owned=new List<object>();
        foreach(dynamic rule in rules) if(rule.Grouping==Group) owned.Add(rule);
        Reconcile(ips,owned,r=>rules.Add((dynamic)r),name=>rules.Remove(name));
    }
    static void Reconcile(HashSet<string> ips,System.Collections.IEnumerable rules,Action<object> add,Action<string> remove) {
        var existing=new Dictionary<string,object>();
        foreach(dynamic rule in rules) if(rule.Grouping==Group) existing[(string)rule.Name]=rule;
        var wanted=Plan(ips);
        foreach(var pair in wanted) {
            if(!existing.ContainsKey(pair.Key)) {
                add(MakeRule(pair.Key,pair.Value));
                continue;
            }
            dynamic r=existing[pair.Key];
            if(r.Protocol!=AnyProtocol || r.Direction!=Direction(pair.Key) || r.Action!=0) {
                object replacement=MakeRule(pair.Key,pair.Value);
                remove(pair.Key);
                add(replacement);
                continue;
            }
            if(r.Profiles!=Int32.MaxValue) r.Profiles=Int32.MaxValue;
            if(!SameAddresses((string)r.RemoteAddresses,pair.Value)) r.RemoteAddresses=pair.Value;
            if(!r.Enabled) r.Enabled=true;
        }
        // Retire old TCP/UDP rules only after both new directions have been added.
        foreach(string key in existing.Keys.Except(wanted.Keys)) remove(key);
    }
    static bool SameAddresses(string actual,string desired) {
        var set=new HashSet<string>();
        foreach(string entry in actual.Split(',')) {
            var range=entry.Split('-');
            if(range.Length>1 && (range.Length!=2 || range[0]!=range[1])) return false;
            var parts=range[0].Split('/');
            if(parts.Length>1 && parts[1]!="255.255.255.255" && parts[1]!="32" && parts[1]!="128") return false;
            set.Add(Address(parts[0]));
        }
        return set.SetEquals(desired.Split(','));
    }
    History history;
    HashSet<string> applied;
    DateTime next;

    void Tick() {
        using (ListLock()) Scan();
    }
    void Scan() {
        string raw=File.ReadAllText(Block);
        var blocked=Parse(raw);
        var trusted=Parse(File.ReadAllText(Trust));
        try {
            if(history==null) history=History.Load();
            var additions=new List<string>();
            bool changed=ReadEvents(history,blocked,trusted,additions);
            if(additions.Count>0) {
                using(var file=new FileStream(Block,FileMode.Open,FileAccess.ReadWrite,FileShare.None))
                using(var reader=new StreamReader(file)) {
                    if(reader.ReadToEnd()!=raw || !Parse(File.ReadAllText(Trust)).SetEquals(trusted))
                        throw new IOException("Lists edited during scan. Retrying.");
                    using(var writer=new StreamWriter(file,reader.CurrentEncoding)) {
                        writer.WriteLine();
                        foreach(string ip in additions) writer.WriteLine(ip);
                    }
                }
                foreach(string ip in additions) Log("Added "+ip+" after five failures");
            }
            if(changed) history.Save();
        } catch(Exception ex) {
            history=null; Log("Monitor error: "+ex.Message);
            blocked=Parse(File.ReadAllText(Block));
        }
        blocked.ExceptWith(trusted);

        if(applied==null || !applied.SetEquals(blocked) || DateTime.UtcNow>=next) {
            Sync(blocked);
            if(applied==null || !applied.SetEquals(blocked))
                Log("Firewall synchronized: "+blocked.Count+" blocked inbound and outbound on all protocols");
            applied=blocked; next=DateTime.UtcNow.AddMinutes(1);
        }
    }
    readonly ManualResetEvent stop=new ManualResetEvent(false);
    Thread worker;
    protected override void OnStart(string[] args) {
        var updater=new Thread(new ThreadStart(CheckUpdates)) { IsBackground=true };
        updater.Start();
        worker=new Thread(delegate() {
            Log("Started. Include network logons: "+network);
            do {
                try { Tick(); } catch(Exception ex) { applied=null; Log("Error: "+ex.Message); }
            } while(!stop.WaitOne(3000));
        });
        worker.IsBackground=true; worker.Start();
    }
    protected override void OnStop() { stop.Set(); worker.Join(15000); }
    static void Check(bool ok) { if(!ok) throw new Exception("Test failed"); }
    static void TestRules() {
        var rules=new List<object>();
        foreach(string proto in new[]{"TCP","UDP"}) {
            dynamic old=Com("FwRule");
            old.Name="RdpGuard "+proto+" 0"; old.Grouping=Group;
            old.Protocol=proto=="TCP"?6:17; old.LocalPorts="3389";
            rules.Add(old);
        }
        var ips=new HashSet<string>{"192.0.2.1","2001:db8::1"};
        Action<string> remove=name=>rules.RemoveAll(o=>((dynamic)o).Name==name);
        Reconcile(ips,rules,rules.Add,remove);
        Check(rules.Count==2);
        var directions=new HashSet<int>();
        foreach(dynamic r in rules) {
            Check(r.Protocol==256 && r.Enabled && r.Profiles==Int32.MaxValue && r.Action==0);
            Check(SameAddresses((string)r.RemoteAddresses,String.Join(",",ips)));
            directions.Add((int)r.Direction);
        }
        Check(directions.SetEquals(new[]{1,2}));
        ips.Remove("192.0.2.1");
        Reconcile(ips,rules,rules.Add,remove);
        foreach(dynamic r in rules) Check(SameAddresses((string)r.RemoteAddresses,"2001:db8::1"));
        ips.Clear(); Reconcile(ips,rules,rules.Add,remove);
        Check(rules.Count==0);
        Console.WriteLine("Passed in-memory Windows Firewall tests: migration, all protocols, both directions, all profiles and removal.");
    }
    static void Test() {
        TestChanges();
        TestRules();
        string ip="192.0.2.1";
        string xml="<Event xmlns='urn:test'><EventData><Data Name='IpAddress'>::ffff:192.0.2.1</Data><Data Name='LogonType'>3</Data></EventData></Event>";
        Check(Source(xml)==null); network=true; Check(Source(xml)==ip);
        network=false; Check(Source(xml.Replace(">3<",">10<"))==ip);
        Check(Address("::1")==null && Address("127.0.0.1")==null && Address("*")==null && Address("-")==null);
        Check(Parse("# test\n"+ip+"\n"+ip+"\n2001:db8::1").Count==2);
        var h=new History();
        for(int i=0;i<4;i++) Check(!h.Hit(ip,i));
        Check(!h.Hit("192.0.2.2",4)); Check(h.Hit(ip,Window)); Check(!h.Hit(ip,Window+1));
        for(int i=0;i<4;i++) Check(!h.Hit("other",i));
        Check(!h.Hit("other",Window+1));
        Check(Plan(new string[0]).Count==0 && Plan(Enumerable.Range(1,101).Select(n=>"192.0.2."+n)).Count==4);
        Check(SameAddresses(ip+"/255.255.255.255",ip));
        string cwd=Directory.GetCurrentDirectory();
        string tmp=Directory.CreateDirectory(Path.Combine(Path.GetTempPath(),Guid.NewGuid().ToString())).FullName;
        try {
            Directory.SetCurrentDirectory(tmp);
            var events=Enumerable.Range(1,10).Select(n=>Tuple.Create((long)n,(long)n,ip)).ToArray();
            var b=new HashSet<string>(); var t=new HashSet<string>(); var a=new List<string>();
            h=new History();
            Apply(h,b,t,a,events.Take(4)); h.Save(); h=History.Load();
            Check(a.Count==0);
            Apply(h,b,t,a,events.Take(5)); Check(a.Count==1 && b.Contains(ip)); h.Save();
            b.Clear(); h=History.Load();
            Apply(h,b,t,a,events.Take(9)); Check(b.Count==0);
            Apply(h,b,t,a,events); Check(b.Contains(ip));
            b.Clear(); t.Add(ip); Apply(new History(),b,t,a,events); Check(b.Count==0);
        } finally {
            Directory.SetCurrentDirectory(cwd);
            File.Delete(Path.Combine(tmp,State));
            Directory.Delete(tmp);
        }
        ReadEvents(new History(),new HashSet<string>(),new HashSet<string>(),new List<string>(),"Application");
        Check(SameAddresses("2001:db8::1-2001:db8::1","2001:db8::1"));
        Console.WriteLine("Passed event query syntax on Application channel and IPv6 normalization.");
        Console.WriteLine("Passed persistence, deduplication, manual removal, reblocking and trusted IP tests.");
        Console.WriteLine("Passed parsing, filtering, rolling window, reset, isolation and firewall planning tests.");
    }
    static void Main(string[] args) {
        if(args.Contains("--test")) { Test(); return; }
        Directory.SetCurrentDirectory(AppDomain.CurrentDomain.BaseDirectory);
        if(args.Contains("--validate") || args.Contains("--probe")) {
            try {
                if(args.Contains("--validate")) {
                    Parse(File.ReadAllText(Block)); Parse(File.ReadAllText(Trust)); History.Load();
                }
                TestRules();
                dynamic policy=Com("FwPolicy2");
                int count=0;
                foreach(dynamic installed in policy.Rules) if(installed.Grouping==Group) count++;
                Console.WriteLine("Existing RdpGuard rule count: "+count);
                ReadEvents(new History(),new HashSet<string>(),new HashSet<string>(),new List<string>());
                Console.WriteLine("Security query succeeded.");
            } catch(Exception ex) { Console.Error.WriteLine(ex.Message); Environment.ExitCode=1; }
            return;
        }
        network=args.Contains("--network");
        Run(new Guard { ServiceName="RdpGuard" });
    }
}






