namespace ServiceLib.Handler.Fmt;

public class VLESSFmt : BaseFmt
{
    public static ProfileItem? Resolve(string str, out string msg)
    {
        msg = ResUI.ConfigurationFormatIncorrect;

        ProfileItem item = new()
        {
            ConfigType = EConfigType.VLESS,
        };

        var url = Utils.TryUri(str);
        if (url == null)
        {
            return null;
        }

        item.Address = url.IdnHost;
        item.Port = url.Port;
        item.Remarks = url.GetComponents(UriComponents.Fragment, UriFormat.Unescaped);
        item.Password = Utils.UrlDecode(url.UserInfo);

        var query = Utils.ParseQueryString(url.Query);
        var tofuRaw = GetQueryValue(query, "tofu")?.Trim();
        item.SetProtocolExtra(item.GetProtocolExtra() with
        {
            VlessEncryption = GetQueryValue(query, "encryption", Global.None),
            Flow = GetQueryValue(query, "flow"),
            TofuPath = string.IsNullOrWhiteSpace(tofuRaw) ? null : tofuRaw
        });
        item.StreamSecurity = GetQueryValue(query, "security");
        ResolveUriQuery(query, ref item);

        return item;
    }

    public static string? ToUri(ProfileItem? item)
    {
        if (item == null)
        {
            return null;
        }

        var remark = string.Empty;
        if (item.Remarks.IsNotEmpty())
        {
            remark = "#" + Utils.UrlEncode(item.Remarks);
        }
        var dicQuery = new Dictionary<string, string>();
        var protoExtra = item.GetProtocolExtra();
        dicQuery.Add("encryption",
            !protoExtra.VlessEncryption.IsNullOrEmpty() ? protoExtra.VlessEncryption : Global.None);
        if (!protoExtra.Flow.IsNullOrEmpty())
        {
            dicQuery.Add("flow", protoExtra.Flow);
        }
        if (!string.IsNullOrWhiteSpace(protoExtra.TofuPath))
        {
            dicQuery.Add("tofu", protoExtra.TofuPath.Trim());
        }
        ToUriQuery(item, Global.None, ref dicQuery);

        return ToUri(EConfigType.VLESS, item.Address, item.Port, item.Password, dicQuery, remark);
    }
}
