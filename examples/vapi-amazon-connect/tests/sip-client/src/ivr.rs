//! Controlled synthetic digits. Recognition is asserted by the AWS flow runner.
use super::*;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub digits: String,
    pub mode: String,
    pub trigger: PathBuf,
    pub sent: PathBuf,
    pub finish: PathBuf,
    pub hangup: String,
    pub tone_ms: u64,
    pub gap_ms: u64,
}

impl Settings {
    pub fn read(path: &Path) -> anyhow::Result<Self> {
        let value: Self = serde_json::from_slice(&fs::read(path)?)?;
        if value.digits.is_empty()
            || value.digits.len() > 20
            || !value
                .digits
                .bytes()
                .all(|b| b.is_ascii_digit() || b == b'#' || b == b'*')
            || !matches!(value.mode.as_str(), "inband" | "rfc4733" | "none")
            || !matches!(value.hangup.as_str(), "source" | "connect")
            || !(80..=1000).contains(&value.tone_ms)
            || !(100..=2000).contains(&value.gap_ms)
            || [&value.trigger, &value.sent, &value.finish]
                .iter()
                .any(|p| !p.is_absolute() || p.exists())
            || value.trigger == value.sent
            || value.trigger == value.finish
            || value.sent == value.finish
        {
            bail!("invalid or stale IVR probe settings");
        }
        Ok(value)
    }
}

fn frequencies(digit: char) -> (f32, f32) {
    match digit {
        '1' => (697.0, 1209.0),
        '2' => (697.0, 1336.0),
        '3' => (697.0, 1477.0),
        '4' => (770.0, 1209.0),
        '5' => (770.0, 1336.0),
        '6' => (770.0, 1477.0),
        '7' => (852.0, 1209.0),
        '8' => (852.0, 1336.0),
        '9' => (852.0, 1477.0),
        '*' => (941.0, 1209.0),
        '0' => (941.0, 1336.0),
        '#' => (941.0, 1477.0),
        _ => unreachable!("validated digit"),
    }
}

pub async fn run(
    settings: &Settings,
    handle: &rvoip_sip::SessionHandle,
    sender: rvoip_sip::AudioSender,
    mut receiver: rvoip_sip::AudioReceiver,
    prompt: Vec<i16>,
    timeout: Duration,
) -> anyhow::Result<serde_json::Value> {
    // Draining is required while the IVR plays prompts, but audio itself is
    // deliberately not accepted as evidence of digit recognition.
    let receiving = tokio::spawn(async move { while receiver.recv().await.is_some() {} });
    let outcome = tokio::time::timeout(timeout, async {
        let mut timestamp = 0;
        for _ in 0..INITIAL_SILENCE_FRAMES {
            send_frame(&sender, vec![0; FRAME_SAMPLES], &mut timestamp).await?;
        }
        for chunk in prompt.chunks(FRAME_SAMPLES) {
            let mut frame = vec![0; FRAME_SAMPLES];
            frame[..chunk.len()].copy_from_slice(chunk);
            send_frame(&sender, frame, &mut timestamp).await?;
        }
        while !settings.trigger.exists() {
            send_frame(&sender, vec![0; FRAME_SAMPLES], &mut timestamp).await?;
        }
        let mut sent = 0;
        if settings.mode != "none" {
            for digit in settings.digits.chars() {
                if settings.mode == "rfc4733" {
                    // The SIP adapter owns telephone-event duration; gap_ms
                    // spaces complete API sends, preserving repeated digits.
                    handle.send_dtmf(digit).await?;
                } else {
                    let (low, high) = frequencies(digit);
                    let mut sample = 0_u64;
                    for _ in 0..settings.tone_ms.div_ceil(20) {
                        let pcm = (0..FRAME_SAMPLES)
                            .map(|_| {
                                let t = sample as f32 / SAMPLE_RATE as f32;
                                sample += 1;
                                (6000.0
                                    * ((std::f32::consts::TAU * low * t).sin()
                                        + (std::f32::consts::TAU * high * t).sin()))
                                    as i16
                            })
                            .collect();
                        send_frame(&sender, pcm, &mut timestamp).await?;
                    }
                }
                sent += 1;
                for _ in 0..settings.gap_ms.div_ceil(20) {
                    send_frame(&sender, vec![0; FRAME_SAMPLES], &mut timestamp).await?;
                }
            }
        }
        fs::write(&settings.sent, b"sent\n")?;
        while !settings.finish.exists() {
            send_frame(&sender, vec![0; FRAME_SAMPLES], &mut timestamp).await?;
        }
        Ok::<_, anyhow::Error>(serde_json::json!({
            "mode": settings.mode, "digits_sent": sent, "trigger_observed": true,
            "recognition_proven_by_sender": false
        }))
    })
    .await;
    receiving.abort();
    let _ = receiving.await;
    outcome.context("IVR probe deadline")?
}
