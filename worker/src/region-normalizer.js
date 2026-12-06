/**
 * EUNORA 활동 지역 표시명 표준화 (외부 API 호출 없음).
 * 입금/주소/인증과 무관한 회원 가입 입력값에만 사용한다.
 * 내부 표준 표기는 짧은 시도명 + 시군구명, 예: "전남 여수시".
 * 시도/시군구가 중복되는 입력은 추정하지 않고 재입력을 요청한다.
 */
const PROVINCES = [
  { name: '서울', aliases: ['서울특별시', '서울시', '서울'] },
  { name: '부산', aliases: ['부산광역시', '부산시', '부산'] },
  { name: '대구', aliases: ['대구광역시', '대구시', '대구'] },
  { name: '인천', aliases: ['인천광역시', '인천시', '인천'] },
  { name: '광주', aliases: ['광주광역시', '광주'] },
  { name: '대전', aliases: ['대전광역시', '대전시', '대전'] },
  { name: '울산', aliases: ['울산광역시', '울산시', '울산'] },
  { name: '세종', aliases: ['세종특별자치시', '세종시', '세종'] },
  { name: '경기', aliases: ['경기도', '경기'] },
  { name: '강원', aliases: ['강원특별자치도', '강원도', '강원'] },
  { name: '충북', aliases: ['충청북도', '충북'] },
  { name: '충남', aliases: ['충청남도', '충남'] },
  { name: '전북', aliases: ['전북특별자치도', '전라북도', '전북'] },
  { name: '전남', aliases: ['전라남도', '전남'] },
  { name: '경북', aliases: ['경상북도', '경북'] },
  { name: '경남', aliases: ['경상남도', '경남'] },
  { name: '제주', aliases: ['제주특별자치도', '제주도', '제주'] },
];

// 시/군/구 최상위 지역 목록. 구체적인 읍·면·동 입력이 뒤따르면 시군구까지만 저장한다.
// 기존 회원 데이터와 호환되는 짧은 시도명을 사용한다.
const DISTRICTS = {
  서울: '종로구 중구 용산구 성동구 광진구 동대문구 중랑구 성북구 강북구 도봉구 노원구 은평구 서대문구 마포구 양천구 강서구 구로구 금천구 영등포구 동작구 관악구 서초구 강남구 송파구 강동구',
  부산: '중구 서구 동구 영도구 부산진구 동래구 남구 북구 해운대구 사하구 금정구 강서구 연제구 수영구 사상구 기장군',
  대구: '중구 동구 서구 남구 북구 수성구 달서구 달성군 군위군',
  인천: '중구 동구 미추홀구 연수구 남동구 부평구 계양구 서구 강화군 옹진군',
  광주: '동구 서구 남구 북구 광산구',
  대전: '동구 중구 서구 유성구 대덕구',
  울산: '중구 남구 동구 북구 울주군',
  세종: '',
  경기: '수원시 성남시 의정부시 안양시 부천시 광명시 평택시 동두천시 안산시 고양시 과천시 구리시 남양주시 오산시 시흥시 군포시 의왕시 하남시 용인시 파주시 이천시 안성시 김포시 화성시 광주시 양주시 포천시 여주시 연천군 가평군 양평군',
  강원: '춘천시 원주시 강릉시 동해시 태백시 속초시 삼척시 홍천군 횡성군 영월군 평창군 정선군 철원군 화천군 양구군 인제군 고성군 양양군',
  충북: '청주시 충주시 제천시 보은군 옥천군 영동군 증평군 진천군 괴산군 음성군 단양군',
  충남: '천안시 공주시 보령시 아산시 서산시 논산시 계룡시 당진시 금산군 부여군 서천군 청양군 홍성군 예산군 태안군',
  전북: '전주시 군산시 익산시 정읍시 남원시 김제시 완주군 진안군 무주군 장수군 임실군 순창군 고창군 부안군',
  전남: '목포시 여수시 순천시 나주시 광양시 담양군 곡성군 구례군 고흥군 보성군 화순군 장흥군 강진군 해남군 영암군 무안군 함평군 영광군 장성군 완도군 진도군 신안군',
  경북: '포항시 경주시 김천시 안동시 구미시 영주시 영천시 상주시 문경시 경산시 의성군 청송군 영양군 영덕군 청도군 고령군 성주군 칠곡군 예천군 봉화군 울진군 울릉군',
  경남: '창원시 진주시 통영시 사천시 김해시 밀양시 거제시 양산시 의령군 함안군 창녕군 고성군 남해군 하동군 산청군 함양군 거창군 합천군',
  제주: '제주시 서귀포시',
};

const CITY_DISTRICTS = {
  '경기 수원시': '장안구 권선구 팔달구 영통구',
  '경기 성남시': '수정구 중원구 분당구',
  '경기 안양시': '만안구 동안구',
  '경기 안산시': '상록구 단원구',
  '경기 고양시': '덕양구 일산동구 일산서구',
  '경기 용인시': '처인구 기흥구 수지구',
  '경기 부천시': '원미구 소사구 오정구',
  '충북 청주시': '상당구 서원구 흥덕구 청원구',
  '충남 천안시': '동남구 서북구',
  '전북 전주시': '완산구 덕진구',
  '경북 포항시': '남구 북구',
  '경남 창원시': '의창구 성산구 마산합포구 마산회원구 진해구',
};

const compact = (value) => String(value ?? '')
  .normalize('NFKC')
  .replace(/[\s\u00a0,./|·()\-_]+/g, '')
  .replace(/[\u200b-\u200d\ufeff]/g, '');

const provAliases = PROVINCES.flatMap((p) => p.aliases.map((alias) => ({
  province: p.name, alias: compact(alias),
}))).sort((a, b) => b.alias.length - a.alias.length);

// 광주광역시와 경기도 광주시는 '광주'만으로는 구분할 수 없다.
const cityRows = Object.entries(DISTRICTS).flatMap(([province, names]) =>
  names.split(' ').filter(Boolean).map((district) => ({
    province, district, target: `${province} ${district}`,
    aliases: [compact(district), compact(district.replace(/[시군구]$/, ''))]
  }))
);
const cityGuRows = Object.entries(CITY_DISTRICTS).flatMap(([city, names]) =>
  names.split(' ').filter(Boolean).map((district) => ({
    city, district, target: `${city} ${district}`,
    aliases: [compact(district), compact(district.replace(/구$/, ''))],
  }))
);

function identifyProvince(s) {
  const found = provAliases.find(({ alias }) => s.startsWith(alias));
  if (!found) return null;
  return { province: found.province, remaining: s.slice(found.alias.length), alias: found.alias };
}

function ambiguity() { return { ok: false, reason: 'ambiguous' }; }
function invalid() { return { ok: false, reason: 'unknown' }; }
function success(region) { return { ok: true, region }; }

/**
 * @returns {{ok: true, region: string}|{ok: false,reason:'ambiguous'|'unknown'}}
 */
export function normalizeRegion(input) {
  const raw = compact(input);
  if (!raw || raw.length > 100) return invalid();
  // "광주" 단독은 광주광역시와 경기 광주시를 혼동할 수 있다.
  if (raw === '광주') return ambiguity();
  if (raw === '광주시') return ambiguity();
  // 부산진구는 지명 자체가 '부산'으로 시작하므로 광역시 접두어로 오인하지 않는다.
  if (raw === '부산진' || raw.startsWith('부산진구')) return success('부산 부산진구');

  const foundProvince = identifyProvince(raw);
  const province = foundProvince?.province || null;
  const remaining = foundProvince ? foundProvince.remaining : raw;

  // 시도명만 입력한 경우에도 서울, 부산처럼 광역권으로 활동하는 회원을 위해 허용.
  // 단, '경기도' 같은 도 이름만 입력하면 시군구를 요구한다.
  if (foundProvince && !remaining) {
    return ['서울', '부산', '대구', '인천', '광주', '대전', '울산', '세종', '제주'].includes(province)
      ? success(province)
      : invalid();
  }

  // '경기광주시'는 경기 광주시, '광주광역시 북구'는 광주 북구.
  // '광주시'만 입력된 경우는 경기 광주시의 정식 명칭으로 취급.
  if (!province && raw === '광주시') return success('경기 광주시');
  // 시도 없는 '광주북구'는 광주광역시임이 확실하므로 특별 허용.
  if (!province && raw.startsWith('광주') && raw !== '광주') {
    const tail = raw.slice('광주'.length);
    if (DISTRICTS.광주.split(' ').some((d) => tail.startsWith(compact(d)))) {
      return normalizeRegion(`광주광역시${tail}`);
    }
  }

  // 앞에서부터 가장 긴 시군구 별칭을 추적한다. 뒤에 읍면동이 있어도 표준 시군구까지만 저장.
  const candidates = cityRows.filter((row) => (!province || row.province === province) &&
    row.aliases.some((alias) => remaining.startsWith(alias)));
  // 예: '강서'는 서울·부산에 모두 있고, '고성'은 강원·경남에 모두 있다.
  if (!candidates.length) {
    // '광주광역시', '서울시' 등의 시도 별칭 처리 후 시도 관할 구를 못 찾으면 추정 금지.
    // '분당구'와 같은 하위 구 이름만 입력한 경우 부모 시가 유일하면 찾아준다.
    const matches = cityGuRows.filter((row) => (!province || row.city.startsWith(province + ' ')) &&
      row.aliases.some((alias) => remaining.startsWith(alias)));
    const targets = [...new Set(matches.map((m) => m.target))];
    if (targets.length === 1) return success(targets[0]);
    if (targets.length > 1) return ambiguity();
    return invalid();
  }
  // 같은 지역 내에서도 별칭 짧은 것보다 긴 것을 우선한다 (서구 vs 서귀포시 등).
  const specificity = (row) => Math.max(...row.aliases.filter((alias) => remaining.startsWith(alias)).map((a) => a.length));
  const longest = Math.max(...candidates.map(specificity));
  const narrowed = candidates.filter((row) => specificity(row) === longest);
  const targets = [...new Set(narrowed.map((m) => m.target))];
  if (targets.length !== 1) return ambiguity();

  const selected = narrowed[0];
  const matchingAlias = selected.aliases.filter((a) => remaining.startsWith(a)).sort((a, b) => b.length - a.length)[0];
  const suffix = remaining.slice(matchingAlias.length);
  const guRows = cityGuRows.filter((row) => row.city === selected.target &&
    row.aliases.some((alias) => suffix.startsWith(alias)));
  if (guRows.length) {
    const maxGu = Math.max(...guRows.map((row) =>
      Math.max(...row.aliases.filter((a) => suffix.startsWith(a)).map((a) => a.length))));
    const best = guRows.filter((row) => row.aliases.some((a) => a.length === maxGu && suffix.startsWith(a)));
    if (best.length === 1) return success(best[0].target);
  }
  // 뒤에 주소 세부사항이 있더라도 시군구까지만 기록한다.
  return success(selected.target);
}
