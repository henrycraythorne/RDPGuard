using System;
using System.Collections.Generic;
using System.Drawing;
using System.Linq;
using System.Threading.Tasks;
using System.Windows.Forms;

partial class Manager {
    ListView ports,patches;
    Label portInfo,patchInfo;
    Button scanButton;
    bool readingPorts,checkingWindows,checkedWindows;
    readonly Color red=Color.FromArgb(170,49,53), green=Color.FromArgb(12,113,87);
    ListView Table(int top,int height,string name) {
        var list=new ListView { Bounds=new Rectangle(12,top,804,height),View=View.Details,
            FullRowSelect=true,MultiSelect=false,HideSelection=false,ShowItemToolTips=true,
            HeaderStyle=ColumnHeaderStyle.Clickable,BorderStyle=BorderStyle.FixedSingle,
            ForeColor=ink,AccessibleName=name };
        host.Controls.Add(list);
        return list;
    }
    void RefreshTab(bool force) {
        if(tabs.SelectedIndex<2) {
            tabs.SelectedTab.Controls.Add(searchBar);
            RenderLists();
        } else if(tabs.SelectedIndex==2) LoadPorts();
        else if(force || !checkedWindows) LoadUpdates();
    }
    void BuildPortTab() {
        host=tabs.TabPages[2];
        portInfo=Caption("Loading local ports...",12,4,804,36,11,true,ink);
        ports=Table(45,264,"Local listeners and managed ports");
        ports.Columns.Add("Port",77);
        ports.Columns.Add("Protocol",91);
        ports.Columns.Add("Local bindings",348);
        ports.Columns.Add("Socket",116);
        ports.Columns.Add("RDPGuard rule",144);
        Caption("Rules control inbound traffic on all interfaces. Listening or bound does not guarantee external access. Default leaves the decision to Windows Firewall and other policies.",12,313,804,52,9,false,ink);
        ActionButton("Open port",12,374,153,green,delegate { SetPort(1); });
        ActionButton("Block port",175,374,153,red,delegate { SetPort(0); });
        ActionButton("Restore default",338,374,172,ink,delegate { SetPort(-1); });
        ActionButton("Refresh ports",652,374,164,blue,delegate { LoadPorts(); });
    }
    async void LoadPorts() {
        if(readingPorts) return;
        readingPorts=true;
        ports.Enabled=false; portInfo.Text="Reading local TCP and UDP endpoints...";
        try {
            var data=await Task.Run(()=>PortEntry.List());
            if(IsDisposed) return;
            var current=ports.SelectedItems.Count==0?null:((PortEntry)ports.SelectedItems[0].Tag).Name;
            ports.BeginUpdate();
            try {
                ports.Items.Clear();
                foreach(var p in data) {
                    var state=p.Bindings.Count==0?"Inactive":p.Protocol==6?"Listening":"Bound";
                    var row=new ListViewItem(new[]{p.Number.ToString(),p.Transport,p.Summary,state,p.Policy}){Tag=p,ToolTipText=p.Summary};
                    if(p.Policy=="Blocked") row.ForeColor=red;
                    if(p.Policy=="Open") row.ForeColor=green;
                    ports.Items.Add(row);
                    if(p.Name==current) row.Selected=true;
                }
            } finally { ports.EndUpdate(); }
            ((ColumnOrder)ports.Tag).Apply();
            if(ports.SelectedItems.Count>0) ports.SelectedItems[0].EnsureVisible();
            portInfo.Text=data.Count(p=>p.Protocol==6 && p.Bindings.Count>0)+" TCP listening   /   "+
                data.Count(p=>p.Protocol==17 && p.Bindings.Count>0)+" UDP bound   /   "+
                data.Count(p=>p.Bindings.Count==0)+" inactive rules";
        } catch(Exception ex) {
            if(!IsDisposed) { ports.Items.Clear(); portInfo.Text="Unable to list ports: "+ex.Message; }
        } finally { readingPorts=false; if(!IsDisposed) ports.Enabled=true; }
    }
    void SetPort(int action) {
        if(readingPorts) return;
        if(ports.SelectedItems.Count==0) { MessageBox.Show(this,"Select a port first."); return; }
        var p=(PortEntry)ports.SelectedItems[0].Tag;
        if(p.Policy=="Unavailable") { MessageBox.Show(this,"Windows Firewall rules could not be read."); return; }
        string verb=action==1?"Open":action==0?"Block":"Remove the RDPGuard rule for";
        string risk=action==1?"This can expose a service to the Internet. Other block rules still take priority.":
            action==0?"This also blocks LAN and trusted clients on this port. You may lose remote access.":
            "Windows Firewall and other policies will determine access. Remote access could change.";
        string warning=verb+" inbound "+p.Transport+" port "+p.Number+" on all profiles and interfaces?\r\n\r\n"+risk;
        int rdp=3389;
        try { rdp=Convert.ToInt32(Microsoft.Win32.Registry.GetValue(@"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp","PortNumber",3389)); } catch {}
        bool sensitive=p.Number==rdp || p.Number==3389 || p.Number==5985 || p.Number==5986 || p.Number==22;
        if(sensitive) warning+="\r\n\r\nRemote administration port. Confirm you have independent console access.";
        if(MessageBox.Show(this,warning,"Confirm inbound firewall change",MessageBoxButtons.YesNo,MessageBoxIcon.Warning,MessageBoxDefaultButton.Button2)!=DialogResult.Yes) return;
        try {
            p.Change(action);
            note.Text="Updated "+p.Transport+" "+p.Number+". Review the RDPGuard rule and effective Windows Firewall policy.";
        } catch(Exception ex) { MessageBox.Show(this,ex.Message,"Firewall change failed"); }
        LoadPorts();
    }
    void BuildUpdateTab() {
        host=tabs.TabPages[3];
        patchInfo=Caption("Windows Update",12,5,804,36,10,true,ink);
        patches=Table(45,265,"Available Windows updates");
        patches.Columns.Add("Update title",450); patches.Columns.Add("KB article",115);
        patches.Columns.Add("Severity",104); patches.Columns.Add("Downloaded",109);
        Caption("This list uses the server's configured Windows Update source. Open Windows Update to review and install updates and schedule any required restart.",12,313,804,52,9,false,ink);
        scanButton=ActionButton("Scan again",12,374,154,ink,delegate { LoadUpdates(); });
        ActionButton("Open Windows Update",578,374,238,blue,delegate {
            try { System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("ms-settings:windowsupdate"){UseShellExecute=true}); }
            catch(Exception ex) { MessageBox.Show(this,"Windows Update Settings is unavailable. "+ex.Message); }
        });
    }
    static List<string[]> SearchWindows(out bool partial) {
        dynamic session=Activator.CreateInstance(Type.GetTypeFromProgID("Microsoft.Update.Session",true));
        session.ClientApplicationID="RDPGuard Manager";
        dynamic searcher=session.CreateUpdateSearcher();
        dynamic results=searcher.Search("IsInstalled=0 and IsHidden=0");
        int code=results.ResultCode;
        partial=code==3;
        if(code!=2 && !partial) throw new InvalidOperationException("Windows Update search result "+code);
        var entries=new List<string[]>();
        dynamic updates=results.Updates;
        for(int i=0;i<(int)updates.Count;i++) {
            dynamic u=updates.Item(i);
            var ids=new List<string>();
            dynamic articles=u.KBArticleIDs;
            for(int j=0;j<(int)articles.Count;j++) ids.Add("KB"+articles.Item(j));
            entries.Add(new string[]{(string)u.Title,String.Join(", ",ids),(string)u.MsrcSeverity??"-",(bool)u.IsDownloaded?"Yes":"No"});
        }
        return entries;
    }
    async void LoadUpdates() {
        if(checkingWindows) return;
        checkingWindows=true; scanButton.Enabled=false;
        patches.Items.Clear();
        patchInfo.Text="Checking Windows Update. This can take several minutes...";
        try {
            bool partial=false;
            var rows=await Task.Run(()=>SearchWindows(out partial));
            if(IsDisposed) return;
            foreach(var row in rows) patches.Items.Add(new ListViewItem(row){ToolTipText=row[0]});
            ((ColumnOrder)patches.Tag).Apply();
            patchInfo.Text=(partial?"Partial results. ":"")+rows.Count+" available update(s)   /   "+
                Guard.ServerTime(DateTime.UtcNow,Guard.ServerZone())+" server time";
            checkedWindows=!partial;
        } catch(Exception ex) {
            if(!IsDisposed) patchInfo.Text="Scan failed (0x"+ex.HResult.ToString("X8")+"). Check Windows Update service and policy.";
        } finally { checkingWindows=false; if(!IsDisposed) scanButton.Enabled=true; }
    }
}
