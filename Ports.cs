using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Globalization;

internal sealed class PortEntry {
    internal const string Group="RdpGuard.Ports.1";
    internal int Protocol,Number;
    internal string Policy="Default";
    internal SortedSet<string> Bindings=new SortedSet<string>();
    internal string Transport { get { return Protocol==6?"TCP":"UDP"; } }
    internal string Name { get { return "RDPGuard Port "+Transport+" "+Number.ToString(CultureInfo.InvariantCulture); } }
    internal string Summary { get { return Bindings.Count==0?"No listener":String.Join(", ",Bindings); } }
    static PortEntry Get(Dictionary<string,PortEntry> found,int proto,int port) {
        var p=new PortEntry{Protocol=proto,Number=port};
        if(!found.ContainsKey(p.Name)) found.Add(p.Name,p);
        return found[p.Name];
    }
    internal static PortEntry[] List() {
        var found=new Dictionary<string,PortEntry>();
        var props=IPGlobalProperties.GetIPGlobalProperties();
        foreach(int proto in new[]{6,17}) {
            var endpoints=proto==6?props.GetActiveTcpListeners():props.GetActiveUdpListeners();
            foreach(var ep in endpoints) {
                if(ep.Port<=0) continue;
                string address=ep.Address.Equals(IPAddress.Any)?"All IPv4":ep.Address.Equals(IPAddress.IPv6Any)?"All IPv6":ep.Address.ToString();
                Get(found,proto,ep.Port).Bindings.Add(address);
            }
        }
        try {
            dynamic policy=Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2",true));
            foreach(dynamic r in policy.Rules) {
                if(r.Grouping!=Group) continue;
                int port; int proto=r.Protocol;
                if((proto!=6 && proto!=17) || !Int32.TryParse((string)r.LocalPorts,out port)) continue;
                var p=Get(found,proto,port);
                if(p.Name==(string)r.Name) p.Policy=!r.Enabled?"Disabled":r.Action==0?"Blocked":"Open";
            }
        } catch(System.Runtime.InteropServices.COMException) {
            foreach(var p in found.Values) p.Policy="Unavailable";
        }
        return found.Values.OrderBy(p=>p.Number).ThenBy(p=>p.Protocol).ToArray();
    }
    internal object NewRule(int action) {
        if((Protocol!=6 && Protocol!=17) || Number<1 || Number>65535 || (action!=0 && action!=1))
            throw new ArgumentException("Invalid firewall rule.");
        dynamic r=Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwRule",true));
        r.Name=Name; r.Grouping=Group; r.Protocol=Protocol; r.Direction=1;
        r.LocalPorts=Number.ToString(CultureInfo.InvariantCulture);
        r.Action=action; r.Profiles=Int32.MaxValue; r.Enabled=true;
        return r;
    }
    internal void Change(int action) {
        dynamic policy=Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2",true));
        dynamic rules=policy.Rules;
        object current=null;
        foreach(dynamic r in rules) {
            if(!String.Equals((string)r.Name,Name,StringComparison.OrdinalIgnoreCase)) continue;
            if(current!=null || r.Grouping!=Group || r.Direction!=1 || r.Protocol!=Protocol ||
                (string)r.LocalPorts!=Number.ToString(CultureInfo.InvariantCulture))
                throw new InvalidOperationException("Conflicting rule name. Review this port in Windows Firewall.");
            current=r;
        }
        if(action==-1) {
            if(current!=null) rules.Remove(Name);
            return;
        }
        if(action!=0 && action!=1) throw new ArgumentException("Invalid action.");
        if(current==null) rules.Add((dynamic)NewRule(action));
        else {
            dynamic r=current;
            r.Action=action; r.Enabled=true;
        }
    }
    internal static void Test() {
        foreach(int proto in new[]{6,17}) foreach(int action in new[]{0,1}) {
            var p=new PortEntry{Protocol=proto,Number=54321};
            dynamic r=p.NewRule(action);
            if(r.Grouping!=Group || r.Name!=p.Name || r.Direction!=1 || r.Action!=action || r.Protocol!=proto ||
                (string)r.LocalPorts!="54321" || !r.Enabled) throw new Exception("Port rule test failed");
        }
        Console.WriteLine("Passed in-memory inbound port rule tests for TCP and UDP.");
    }
}
