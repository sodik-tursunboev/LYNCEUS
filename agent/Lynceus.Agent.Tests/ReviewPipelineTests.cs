using System.Net;
using System.Text;

namespace Lynceus.Agent.Tests;

/// <summary>Deep review of the file pipeline: one bad file must never stop the ones behind it, and nothing is lost silently.</summary>
public class ReviewPipelineTests
{
    private static readonly byte[] Pdf = Encoding.ASCII.GetBytes("%PDF-1.7\nhello");

    private static FakeCore BreaksOn(string poison, Func<HttpResponseMessage> how) => new()
    {
        Respond = s => s.Name == poison ? how() : FakeCore.Json(FakeCore.Suspicious),
    };

    [Theory]
    [InlineData("a server error")]
    [InlineData("a broken answer")]
    [InlineData("a timeout")]
    public async Task A_file_the_core_cannot_survive_does_not_stop_the_files_after_it(string how)
    {
        using var dir = new TestDir();
        var fake = BreaksOn("a-poison.pdf", () => how switch
        {
            "a server error" => new HttpResponseMessage(HttpStatusCode.InternalServerError),
            "a broken answer" => throw new HttpRequestException(HttpRequestError.ResponseEnded, "the core died while reading this file", new IOException("cut")),
            _ => throw new TaskCanceledException("no answer in time"),
        });
        using var rig = new Rig(dir.Path, fake);
        rig.Start();
        rig.Write("a-poison.pdf", Pdf);
        await Wait.Until(() => !fake.Requests.IsEmpty, "a first attempt");
        rig.Write("later.exe", Encoding.ASCII.GetBytes("MZ later"));
        await Wait.Until(() => rig.Outcomes.ToArray().Any(o => o.Event.Name == "later.exe"), "the file after the poisoned one", 5_000);

        // and the poisoned one is given up on after MaxAttempts, said out loud, never called safe
        await Wait.Until(() => rig.Pipeline.Stats.GaveUp == 1, "the poisoned file to be given up on", 5_000);
        Assert.Empty(rig.Spool.Snapshot());
        var said = Assert.Single(rig.Outcomes.ToArray(), o => o.Event.Name == "a-poison.pdf");
        Assert.Equal("ERROR", said.Verdict.State);
        Assert.Contains("not marked safe", ToastText.ForFile(said)!.Value.Body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_core_that_fails_on_every_file_loses_none_of_them()
    {
        using var dir = new TestDir();
        var broken = true;
        var fake = new FakeCore { Respond = _ => broken ? new HttpResponseMessage(HttpStatusCode.InternalServerError) : FakeCore.Json(FakeCore.Suspicious) };
        using var rig = new Rig(dir.Path, fake);
        rig.Start();
        rig.Write("one.pdf", Pdf);
        rig.Write("two.pdf", Pdf.Concat(new byte[] { 1 }).ToArray());
        await Wait.Until(() => fake.Requests.Count >= 8, "more tries than MaxAttempts");
        Assert.Equal((0, 0L), (rig.Judged, rig.Pipeline.Stats.GaveUp)); // the core is at fault, not a file
        broken = false;
        await Wait.Until(() => rig.Judged == 2, "both verdicts once the core works again");
    }

    [Fact]
    public async Task A_core_that_is_only_busy_is_not_held_against_the_file()
    {
        using var dir = new TestDir();
        var busy = 0;
        var fake = new FakeCore();
        fake.Respond = s => s.Name == "big.pdf" && Interlocked.Increment(ref busy) <= 6 ? new HttpResponseMessage(HttpStatusCode.ServiceUnavailable) : FakeCore.Json(FakeCore.Suspicious);
        using var rig = new Rig(dir.Path, fake);
        rig.Start();
        rig.Write("big.pdf", Pdf);
        await Wait.Until(() => rig.Judged == 1, "a verdict after the core was busy six times");
        Assert.Equal(0, rig.Pipeline.Stats.GaveUp);
    }

    [Fact]
    public async Task An_unexpected_failure_on_one_file_does_not_stop_the_files_after_it()
    {
        using var dir = new TestDir();
        var fake = BreaksOn("a-poison.pdf", () => throw new InvalidOperationException("something nobody foresaw"));
        using var rig = new Rig(dir.Path, fake);
        rig.Start();
        rig.Write("a-poison.pdf", Pdf);
        await Wait.Until(() => !fake.Requests.IsEmpty, "a first attempt");
        rig.Write("later.exe", Encoding.ASCII.GetBytes("MZ later"));
        await Wait.Until(() => rig.Outcomes.ToArray().Any(o => o.Event.Name == "later.exe"), "the file after it", 5_000);
    }

    [Fact]
    public async Task A_download_mark_naming_an_impossible_host_costs_the_origin_not_the_verdict()
    {
        // U+FFFC is a character no internationalised name may hold: the address parses, asking for its host throws
        const string mark = "[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://page.test/\r\nHostUrl=http://\uFFFC.com/x\r\n";
        Assert.Equal("page.test", MarkOfTheWeb.HostFrom(mark));
        using var dir = new TestDir();
        using var rig = new Rig(dir.Path);
        rig.Start();
        var path = rig.Write("a.pdf", Pdf);
        File.WriteAllText(path + ":Zone.Identifier", mark);
        File.SetLastWriteTimeUtc(path, DateTime.UtcNow);
        await Wait.Until(() => rig.Judged == 1, "a verdict", 5_000);
        Assert.Equal("page.test", Assert.Single(rig.Fake.To("/v1/files/analyze")).Host);
    }

    [Fact]
    public async Task A_name_that_only_looks_like_an_office_lock_file_is_judged()
    {
        using var dir = new TestDir();
        using var rig = new Rig(dir.Path);
        rig.Start();
        rig.Write("~$invoice.docm", new byte[162]); // what Word writes next to an open document
        rig.Write("~$~$setup.exe", Encoding.ASCII.GetBytes("MZ" + new string('x', 5000)));
        rig.Write("~$half.crdownload", new byte[5000]); // still being downloaded
        await Wait.Until(() => rig.Judged == 1, "the program", 5_000);
        await Task.Delay(300);
        Assert.Equal("~$~$setup.exe", Assert.Single(rig.Outcomes).Event.Name);

        rig.Pipeline.Rescan(DateTimeOffset.UtcNow.AddMinutes(-5)); // the other way a file is found
        await Task.Delay(300);
        Assert.Single(rig.Outcomes);
    }

    [Theory]
    [InlineData("ahead of the clock")]
    [InlineData("[]")]
    [InlineData("{\"checkpoint\":5}")]
    public async Task A_checkpoint_that_cannot_be_right_neither_hides_files_nor_stops_the_agent(string state)
    {
        using var dir = new TestDir();
        using var rig = new Rig(dir.Path);
        Directory.CreateDirectory(rig.Config.ResolvedDataDir);
        File.WriteAllText(
            Path.Combine(rig.Config.ResolvedDataDir, "state.json"),
            state.StartsWith("ahead", StringComparison.Ordinal) ? $$"""{"checkpoint":"{{DateTimeOffset.UtcNow.AddDays(400):O}}"}""" : state);
        rig.Write("while-stopped.pdf", Pdf);
        rig.Start();
        await Wait.Until(() => rig.Judged == 1, "the file that arrived while the agent was off", 5_000);
    }

    [Fact]
    public async Task A_waiting_file_that_is_locked_for_a_while_is_judged_when_it_is_released()
    {
        using var dir = new TestDir();
        using var rig = new Rig(dir.Path, tweak: c => c with { GiveUpSeconds = 60 });
        var path = rig.Write("open-in-word.docx", Pdf);
        var info = new FileInfo(path);
        rig.Spool.TryAdd(new FileEvent(FilePipeline.EventId(path, info.Length, info.LastWriteTimeUtc.Ticks), path, info.Name, info.Length, info.LastWriteTimeUtc.Ticks, DateTimeOffset.UtcNow));
        using (new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            for (var i = 0; i < rig.Config.MaxAttempts + 2; i++)
            {
                await Wait.Until(() => rig.Spool.NextDue(DateTimeOffset.UtcNow) is not null, "the file to be due again");
                Assert.True(await rig.Pipeline.DeliverOneAsync(CancellationToken.None));
            }

            Assert.Single(rig.Spool.Snapshot()); // still waiting: ten minutes are allowed for a lock, not a few tries
        }

        await Wait.Until(() => rig.Spool.NextDue(DateTimeOffset.UtcNow) is not null, "the file to be due again");
        Assert.True(await rig.Pipeline.DeliverOneAsync(CancellationToken.None));
        Assert.Equal("open-in-word.docx", Assert.Single(rig.Outcomes).Event.Name);
    }

    [Fact]
    public async Task A_file_the_core_refuses_is_announced_as_not_checked()
    {
        using var dir = new TestDir();
        using var rig = new Rig(dir.Path, new FakeCore { Respond = _ => new HttpResponseMessage(HttpStatusCode.UnprocessableEntity) });
        rig.Start();
        rig.Write("a.exe", Encoding.ASCII.GetBytes("MZ"));
        await Wait.Until(() => rig.Judged == 1, "the notice");
        Assert.Equal("Lynceus could not check a file", ToastText.ForFile(rig.Outcomes[0])!.Value.Title);
        Assert.Equal(0, rig.Pipeline.Stats.Judged);
    }
}
