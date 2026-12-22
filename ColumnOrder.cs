using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Windows.Forms;
using Microsoft.Win32;

partial class Manager {
    enum Kind { Text, IP, Timestamp, Number, Binding, KB, Severity }
    sealed class ColumnOrder : IComparer {
        readonly Kind[] types;
        readonly ListView table;
        readonly string[] headers;
        readonly string key;
        internal int column;
        internal bool descending;
        const string Settings=@"HKEY_CURRENT_USER\Software\RDPGuard\Manager\Sort";
        internal ColumnOrder(ListView view,string name,int initial,bool desc,params Kind[] columns) {
            types=columns; table=view; column=initial; descending=desc; key=name;
            headers=table.Columns.Cast<ColumnHeader>().Select(h=>h.Text).ToArray();
            try {
                int value=(int)Registry.GetValue(Settings,key,0);
                if(value>=-types.Length && value<=types.Length && value!=0) {
                    column=Math.Abs(value)-1; descending=value<0;
                }
            } catch(Exception) { }
            table.HeaderStyle=ColumnHeaderStyle.Clickable;
            table.ColumnClick+=delegate(object sender,ColumnClickEventArgs args) { Click(args.Column,true); };
            table.Tag=this;
            Mark();
        }
        internal void Click(int index,bool save) {
            descending=index==column?!descending:false;
            column=index;
            if(save) try { Registry.SetValue(Settings,key,(index+1)*(descending?-1:1)); } catch(Exception) { }
            Mark();
            Apply();
        }
        void Mark() {
            for(int i=0;i<headers.Length;i++)
                table.Columns[i].Text=headers[i]+(i==column?(descending?" \u25bc":" \u25b2"):"");
        }
        internal void Apply() {
            if(column<0 || table.Items.Count<2) return;
            table.ListViewItemSorter=this;
            table.Sort();
            table.ListViewItemSorter=null;
        }
        static int IPCompare(string a,string b) {
            string[] left=a.Split('/'),right=b.Split('/');
            IPAddress l,r;
            bool la=IPAddress.TryParse(left[0],out l),ra=IPAddress.TryParse(right[0],out r);
            if(la!=ra) return la?-1:1;
            if(!la) return StringComparer.OrdinalIgnoreCase.Compare(a,b);
            byte[] x=l.GetAddressBytes(),y=r.GetAddressBytes();
            if(x.Length!=y.Length) return x.Length.CompareTo(y.Length);
            for(int j=0;j<x.Length;j++) if(x[j]!=y[j]) return x[j].CompareTo(y[j]);
            return Integer(left.Length==1?"0":left[1]).CompareTo(Integer(right.Length==1?"0":right[1]));
        }
        static long Integer(string s) {
            long n;
            return Int64.TryParse(s,out n)?n:-1;
        }
        static int Severity(string s) {
            return Array.IndexOf(new[]{"Low","Moderate","Important","Critical"},s);
        }
        public int Compare(object first,object second) {
            var a=(ListViewItem)first; var b=(ListViewItem)second;
            string x=a.SubItems[column].Text,y=b.SubItems[column].Text;
            int result;
            switch(types[column]) {
                case Kind.IP: result=IPCompare(x,y); break;
                case Kind.Timestamp:
                    long tx=a.Tag is long?(long)a.Tag:0,ty=b.Tag is long?(long)b.Tag:0;
                    if((tx==0)!=(ty==0)) return tx==0?1:-1;
                    result=tx.CompareTo(ty); break;
                case Kind.Number: result=Integer(x).CompareTo(Integer(y)); break;
                case Kind.Binding: result=IPCompare(x.Split(',')[0],y.Split(',')[0]); break;
                case Kind.KB: result=Integer(x.Split(',')[0].Replace("KB","")).CompareTo(Integer(y.Split(',')[0].Replace("KB",""))); break;
                case Kind.Severity: result=Severity(x).CompareTo(Severity(y)); break;
                default: result=StringComparer.OrdinalIgnoreCase.Compare(x,y); break;
            }
            if(result==0) result=StringComparer.OrdinalIgnoreCase.Compare(x,y);
            if(result!=0) return descending?-Math.Sign(result):Math.Sign(result);
            if(types[0]==Kind.IP) return IPCompare(a.Text,b.Text);
            if(types[0]==Kind.Number) {
                int n=Integer(a.Text).CompareTo(Integer(b.Text));
                if(n!=0) return n;
                return StringComparer.Ordinal.Compare(a.SubItems[1].Text,b.SubItems[1].Text);
            }
            return StringComparer.OrdinalIgnoreCase.Compare(a.Text,b.Text);
        }
    }
    readonly Dictionary<string,long>[] addedTicks={new Dictionary<string,long>(),new Dictionary<string,long>()};
    readonly string[][] lastView=new string[2][];
    void BindSorting() {
        new ColumnOrder(lists[0],"Blocked",1,true,Kind.IP,Kind.Timestamp,Kind.Text);
        new ColumnOrder(lists[1],"Allowed",-1,false,Kind.IP,Kind.Timestamp,Kind.Text);
        new ColumnOrder(ports,"Ports",0,false,Kind.Number,Kind.Text,Kind.Binding,Kind.Text,Kind.Text);
        new ColumnOrder(patches,"Windows",-1,false,Kind.Text,Kind.KB,Kind.Severity,Kind.Text);
    }
}
