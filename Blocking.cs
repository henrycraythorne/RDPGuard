using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Xml.Linq;

partial class Guard {
    const string RuleFile="BlockingRules.txt";
    internal class Rules {
        public int Failures=7, Minutes=10, Releases=3;
        public override string ToString() { return Failures+","+Minutes+","+Releases; }
        public static Rules ParseRule(string text) {
            var p=text.Trim().Split(',');
            int f,m,r;
            if(p.Length!=3 || !int.TryParse(p[0],out f) || f<1 || f>1000 ||
               !int.TryParse(p[1],out m) || m<1 || m>10080 ||
               !int.TryParse(p[2],out r) || r<0 || r>100)
                throw new FormatException("Use 1-1000 failures, 1-10080 minutes and 0-100 releases.");
            return new Rules{Failures=f,Minutes=m,Releases=r};
        }
    }
    internal static Rules LoadRules() {
        return File.Exists(RuleFile)?Rules.ParseRule(File.ReadAllText(RuleFile)):new Rules();
    }
    internal static void SaveRules(string value) {
        var rules=Rules.ParseRule(value);
        using(ListLock()) {
            File.WriteAllText(RuleFile+".tmp",rules.ToString());
            if(File.Exists(RuleFile)) File.Replace(RuleFile+".tmp",RuleFile,null);
            else File.Move(RuleFile+".tmp",RuleFile);
            Log("Blocking rules (failures, minutes, releases): "+rules);
        }
    }
    internal sealed class Pause {
        public long Start,End;
        public int Count;
        public bool Manual;
        public XElement Serialize(string ip) {
            return new XElement("Pause",new XAttribute("ip",ip),new XAttribute("start",Start),
                new XAttribute("end",End),new XAttribute("count",Count),new XAttribute("manual",Manual));
        }
        public static Pause Read(XElement e) {
            return new Pause{Start=(long)e.Attribute("start"),End=(long)e.Attribute("end"),
                Count=(int)e.Attribute("count"),Manual=(bool)e.Attribute("manual")};
        }
    }
    internal static Dictionary<string,Pause> ActiveTimers() {
        var timers=new Dictionary<string,Pause>();
        if(!File.Exists(State)) return timers;
        long now=DateTime.UtcNow.Ticks;
        using(var file=new FileStream(State,FileMode.Open,FileAccess.Read,FileShare.ReadWrite|FileShare.Delete))
        using(var reader=System.Xml.XmlReader.Create(file,new System.Xml.XmlReaderSettings{IgnoreWhitespace=true})) {
            reader.MoveToContent();
            if(reader.IsEmptyElement) return timers;
            reader.ReadStartElement("History");
            while(reader.IsStartElement("Pause")) {
                var e=(XElement)XNode.ReadFrom(reader);
                var timer=Pause.Read(e);
                if(timer.End>now) timers[(string)e.Attribute("ip")]=timer;
            }
        }
        return timers;
    }
    internal static void Temporary(string input,int minutes) {
        string ip=Address(input.Trim());
        if(ip==null || minutes<1 || minutes>10080) throw new ArgumentException("Enter one IP and a duration from 1 to 10080 minutes.");
        using(ListLock()) {
            if(LocalNetworks.Read().Contains(ip) || ListIPs(true).Contains(ip)) throw new InvalidOperationException("Local or allowed IP.");
            if(ListIPs(false).Contains(ip)) throw new InvalidOperationException("This IP already has a permanent block.");
            var h=History.Load();
            long now=DateTime.UtcNow.Ticks;
            Pause prior;
            if(h.pauses.TryGetValue(ip,out prior) && prior.End>now) throw new InvalidOperationException("This IP already has a temporary block.");
            h.pauses[ip]=new Pause{Start=now,End=now+TimeSpan.FromMinutes(minutes).Ticks,Manual=true,Count=prior==null?0:prior.Count};
            h.Save();
            Log("Manual temporary block "+ip+" for "+minutes+" minutes.");
        }
    }
    // Caller holds the list lock. Preserve the suppression boundary when reading delayed events.
    static bool ReleaseTimer(string ip) {
        var h=History.Load();
        Pause p;
        long now=DateTime.UtcNow.Ticks;
        if(!h.pauses.TryGetValue(ip,out p) || p.End<=now) return false;
        p.End=now;
        h.Save();
        Log("Released temporary block "+ip);
        return true;
    }
}
