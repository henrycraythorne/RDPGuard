using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;

// This overlay follows the adapters. Never write transient prefixes to TrustedIPs.txt.
sealed class LocalNetworks {
    sealed class Prefix {
        internal byte[] network;
        internal int length;
        internal string Name { get { return new IPAddress(network)+"/"+length; } }
        internal bool Matches(byte[] b) {
            if(b.Length!=network.Length) return false;
            for(int i=0;i*8<length;i++) if((b[i]&Mask(length-i*8))!=network[i]) return false;
            return true;
        }
    }
    readonly List<Prefix> entries=new List<Prefix>();
    internal IEnumerable<string> Names { get { return entries.Select(p=>p.Name).OrderBy(x=>x,StringComparer.Ordinal); } }
    static int Mask(int bits) { return bits<=0?0:bits>=8?255:256-(1<<(8-bits)); }
    internal void Add(IPAddress ip,int bits) {
        byte[] b=ip.GetAddressBytes();
        int width=b.Length*8;
        if(IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any)) return;
        int minimum=width;
        if(width==32) {
            if(b[0]==10) minimum=8;
            if(b[0]==172 && b[1]>=16 && b[1]<32) minimum=12;
            if((b[0]==192 && b[1]==168) || (b[0]==169 && b[1]==254)) minimum=16;
        } else {
            if((b[0]&254)==252) minimum=7;
            if(ip.IsIPv6LinkLocal) minimum=10;
        }
        if(bits<=0 || bits>width) bits=width;
        bits=Math.Max(bits,minimum);
        for(int i=0;i<b.Length;i++) b[i]=(byte)(b[i]&Mask(bits-i*8));
        var prefix=new Prefix{network=b,length=bits};
        if(!entries.Any(p=>p.Name==prefix.Name)) entries.Add(prefix);
    }
    internal bool InRange(string name,string ip) {
        IPAddress addr;
        if(!IPAddress.TryParse(ip,out addr)) return false;
        if(addr.IsIPv4MappedToIPv6) addr=addr.MapToIPv4();
        return entries.Any(p=>p.Name==name && p.Matches(addr.GetAddressBytes()));
    }
    internal bool Contains(string ip) {
        IPAddress address;
        if(!IPAddress.TryParse(ip,out address)) return false;
        if(address.IsIPv4MappedToIPv6) address=address.MapToIPv4();
        var b=address.GetAddressBytes();
        return entries.Any(p=>p.Matches(b));
    }
    internal static LocalNetworks Read() {
        var result=new LocalNetworks();
        foreach(var nic in NetworkInterface.GetAllNetworkInterfaces()) {
            if(nic.OperationalStatus!=OperationalStatus.Up || nic.NetworkInterfaceType==NetworkInterfaceType.Loopback) continue;
            foreach(var u in nic.GetIPProperties().UnicastAddresses) {
                if(u.DuplicateAddressDetectionState==DuplicateAddressDetectionState.Duplicate ||
                   u.DuplicateAddressDetectionState==DuplicateAddressDetectionState.Invalid) continue;
                result.Add(u.Address,u.PrefixLength);
            }
        }
        return result;
    }
}

partial class Guard {
    static void TestNetworks() {
        var lan=new LocalNetworks();
        lan.Add(IPAddress.Parse("192.168.23.17"),23);
        lan.Add(IPAddress.Parse("fd01:2:3:4::5"),64);
        lan.Add(IPAddress.Parse("203.0.113.45"),24);
        Check(lan.Contains("::ffff:192.168.22.7") && lan.Contains("192.168.23.254") && !lan.Contains("192.168.24.1"));
        Check(lan.Contains("fd01:2:3:4::ff") && !lan.Contains("fd01:2:3:5::ff"));
        Check(lan.Contains("203.0.113.45") && !lan.Contains("203.0.113.46"));
        var h=new History(); var b=new HashSet<string>(); var a=new List<string>();
        Apply(h,b,new HashSet<string>(),a,Enumerable.Range(1,9).Select(n=>Tuple.Create((long)n,(long)n,"192.168.23.72")),lan);
        Check(h.hits.Count==0 && b.Count==0);
        b.Add("192.168.23.12"); b.Add("192.168.24.1");
        b.RemoveWhere(lan.Contains); Check(b.SetEquals(new[]{"192.168.24.1"}));
        Console.WriteLine("Passed local subnet, own address, IPv6 and failure exclusion tests.");
    }
}
