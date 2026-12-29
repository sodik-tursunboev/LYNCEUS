using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;

namespace Lynceus.Agent.Tests;

/// <summary>Deep review of the quarantine folder: links, damaged records and read-only files.</summary>
public sealed class ReviewQuarantineTests : IDisposable
{
    private readonly TestDir dir = new();
    private readonly string id = Guid.NewGuid().ToString("D");
    private readonly string root;
    private readonly string path;
    private readonly string sha;

    public ReviewQuarantineTests()
    {
        root = Path.Combine(dir.Path, "quarantine");
        path = Path.Combine(dir.Sub("downloads"), "bad.exe");
        var body = Encoding.ASCII.GetBytes("MZ judged dangerous");
        File.WriteAllBytes(path, body);
        sha = Convert.ToHexString(SHA256.HashData(body)).ToLowerInvariant();
    }

    public void Dispose()
    {
        foreach (var file in new DirectoryInfo(dir.Path).EnumerateFiles("*", SearchOption.AllDirectories))
        {
            file.Attributes = FileAttributes.Normal;
        }

        dir.Dispose();
    }

    private string Payload => Path.Combine(root, id, "payload.quar");

    private string Sealed => Path.Combine(root, id, "payload.sealed");

    private void SetKey(string key)
    {
        var file = Path.Combine(root, id, "record.json");
        var record = JsonNode.Parse(File.ReadAllText(file))!;
        record["key"] = key;
        File.WriteAllText(file, record.ToJsonString());
    }

    [Fact]
    public void A_file_is_not_restored_through_a_folder_that_has_become_a_link()
    {
        var store = new QuarantineStore(root);
        Assert.True(store.Quarantine(id, path, sha).Ok);
        var startup = dir.Sub("startup");
        Directory.Delete(Path.GetDirectoryName(path)!);
        TestLinks.Folder(Path.GetDirectoryName(path)!, startup);
        var result = store.Restore(id);
        Assert.Equal((false, "link"), (result.Ok, result.Reason));
        Assert.Empty(Directory.GetFiles(startup));
        Assert.True(File.Exists(Payload));
    }

    [Fact]
    public void A_damaged_key_in_one_record_does_not_stop_the_agent_or_the_others()
    {
        var store = new QuarantineStore(root);
        Assert.True(store.Quarantine(id, path, sha).Ok);
        SetKey("not base64 !");
        File.WriteAllText(Sealed, "x");
        store.SealAll(); // runs when the agent starts: it must not throw
        var result = store.Restore(id); // the plain copy is still there and right
        Assert.True(result.Ok, result.Reason);
        Assert.True(File.Exists(path));
    }

    [WindowsFact]
    public void A_read_only_file_is_sealed_like_any_other_and_comes_back_read_only()
    {
        File.SetAttributes(path, FileAttributes.ReadOnly);
        var store = new QuarantineStore(root);
        Assert.True(store.Quarantine(id, path, sha).Ok);
        Assert.Equal("ok", store.Seal(id).Reason);
        Assert.False(File.Exists(Payload), "the plain copy is still there");
        Assert.True(store.Restore(id).Ok);
        Assert.True(File.GetAttributes(path).HasFlag(FileAttributes.ReadOnly));
    }

    [WindowsFact]
    public void A_read_only_file_on_another_disk_is_removed_once_its_copy_is_verified()
    {
        File.SetAttributes(path, FileAttributes.ReadOnly);
        var result = new QuarantineStore(root, new FaultFs { CrossVolume = true }).Quarantine(id, path, sha);
        Assert.Equal((true, "ok"), (result.Ok, result.Reason));
        Assert.False(File.Exists(path));
    }
}
